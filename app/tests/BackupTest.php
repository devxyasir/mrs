<?php
declare(strict_types=1);

use Mrs\Domain\BackupService;
use Mrs\Domain\DomainException;
use Mrs\Security\Rbac;

// --- Weekly unencrypted server backups ---
check('backup actions admin only',
    Rbac::allowed('admin', 'settings.backup.create')
    && !Rbac::allowed('manager', 'settings.backup.download')
    && !Rbac::allowed('viewer', 'settings.backup.status'));

$backupDir = sys_get_temp_dir() . '/mrs-backups-'
    . bin2hex(random_bytes(4));
$backupSvc = new BackupService($db, $exportSvc, $audit, $backupDir);

check('no backup means due', $backupSvc->isDue()
    && $backupSvc->lastBackupAt() === null
    && $backupSvc->listBackups() === []);

$created = $backupSvc->runIfDue(1, '127.0.0.1', 'weekly');
check('weekly backup created when due', $created !== null
    && preg_match(
        '/^mrs-backup-\d{8}-\d{6}\.sql$/', $created['name']
    ) === 1
    && is_file($backupDir . '/' . $created['name']));
check('backup folder deny-all htaccess written',
    is_file($backupDir . '/.htaccess')
    && str_contains(
        (string) file_get_contents($backupDir . '/.htaccess'),
        'Require all denied'
    ));
check('backup file is 0600',
    (fileperms($backupDir . '/' . $created['name']) & 0777)
        === 0600);
$backupSql = (string) file_get_contents(
    $backupDir . '/' . $created['name']
);
check('backup is plain decrypted sql',
    str_contains($backupSql, 'MRS-FORMAT: decrypted-v1')
    && str_contains($backupSql, 'INSERT INTO `labour`'));
$pwHashNow = (string) $db->query(
    'SELECT pw_hash FROM users WHERE id = 1'
)->fetchColumn();
check('backup excludes secrets',
    !str_contains($backupSql, $pwHashNow)
    && !str_contains($backupSql, 'pw_hash')
    && !str_contains($backupSql, 'wrapped_dek')
    && !str_contains($backupSql, 'token_hash'));
check('not due again within a week',
    !$backupSvc->isDue()
    && $backupSvc->runIfDue(1, '127.0.0.1', 'weekly') === null);
check('due again after 7 days',
    $backupSvc->isDue(time() + 8 * 86400));

// Retention: keep last 8.
for ($i = 0; $i < 10; $i++) {
    $old = $backupDir . '/mrs-backup-2020010' . $i
        . '-000000.sql';
    file_put_contents($old, "-- old backup $i\n");
    touch($old, time() - (30 - $i) * 86400);
}
$manual = $backupSvc->create(1, '127.0.0.1', 'manual');
check('manual backup created', is_file(
    $backupDir . '/' . $manual['name']
));
check('retention keeps last 8',
    count($backupSvc->listBackups()) === BackupService::RETENTION);

// Download gating: both passwords required.
try {
    $backupSvc->download(
        1, 'brand new password 9', 'wrong-export-word',
        $manual['name'], '127.0.0.9'
    );
    check('backup download wrong export password refused', false);
} catch (DomainException $e) {
    check('backup download wrong export password refused',
        $e->getMessage() === 'E_EXPORT_PASSWORD');
}
try {
    $backupSvc->download(
        1, 'brand new password 9', 'new-export-word-456',
        '../secret.sql', '127.0.0.1'
    );
    check('backup download path traversal refused', false);
} catch (DomainException) {
    check('backup download path traversal refused', true);
}
$downloaded = $backupSvc->download(
    1, 'brand new password 9', 'new-export-word-456',
    $manual['name'], '127.0.0.1'
);
check('backup download with both passwords',
    str_contains($downloaded, 'MRS-FORMAT: decrypted-v1'));

// Restore round-trip: import the backup file (merge).
$restore = $importSvc->importSql(
    1, 'brand new password 9', 'new-export-word-456',
    $downloaded, 'merge', '127.0.0.1'
);
check('backup restores via import',
    ($restore['format'] ?? '') === 'decrypted');

// Delete gating + effect.
checkThrows('backup delete wrong password refused', fn () =>
    $backupSvc->delete(
        1, 'wrong admin password', 'new-export-word-456',
        $manual['name'], '127.0.0.10'
    ));
$backupSvc->delete(
    1, 'brand new password 9', 'new-export-word-456',
    $manual['name'], '127.0.0.1'
);
check('backup deleted',
    !is_file($backupDir . '/' . $manual['name']));

// Cron token: generated once, hash stored, verified.
check('cron token initially unset', !$backupSvc->cronTokenSet()
    && $backupSvc->verifyCronToken(null));
$cronToken = $backupSvc->generateCronToken(1, '127.0.0.1');
check('cron token generated and verifies',
    strlen($cronToken) === 48 && $backupSvc->cronTokenSet()
    && $backupSvc->verifyCronToken($cronToken)
    && !$backupSvc->verifyCronToken('wrong-token')
    && !$backupSvc->verifyCronToken(null));
$storedToken = (string) $db->query(
    "SELECT setting_value FROM app_settings
     WHERE setting_key = 'backup_cron_token_hash'"
)->fetchColumn();
check('only cron token hash stored',
    $storedToken !== '' && $storedToken !== $cronToken
    && !str_contains($storedToken, $cronToken));

check('backup actions audited', (int) $db->query(
    "SELECT COUNT(*) FROM audit_log
     WHERE action LIKE 'settings.backup.%' AND outcome = 'ok'"
)->fetchColumn() >= 4);

// --- Live word-by-word smart search ---
$db->exec('CREATE TABLE IF NOT EXISTS labour_search_tokens (
    labour_id INTEGER NOT NULL, token_idx BLOB NOT NULL,
    PRIMARY KEY (labour_id, token_idx))');
$smartId = $labourSvc->create([
    'full_name' => 'Zubair Ahmed', 'country' => 'PK',
    'passport' => 'ZX9876543', 'eid' => '784199988877766',
    'site' => 'Marina Tower', 'contact1' => '+971509998877',
    'contact2' => null, 'company_id' => $seedCompanyId,
], 1, '127.0.0.1');
$smartHits = static fn (string $term): array => array_map(
    static fn (array $r): string => (string) $r['id'],
    $labourSvc->search('smart', $term)
);
check('smart search name prefix per word',
    in_array($smartId, $smartHits('zub ahm'), true));
check('smart search single partial word',
    in_array($smartId, $smartHits('zuba'), true));
check('smart search passport prefix',
    in_array($smartId, $smartHits('zx987'), true));
check('smart search contact prefix',
    in_array($smartId, $smartHits('97150999'), true));
check('smart search site word prefix',
    in_array($smartId, $smartHits('marina tow'), true));
check('smart search company word prefix',
    in_array($smartId, $smartHits('fan zubair'), true));
check('smart search AND across words excludes mismatch',
    !in_array($smartId, $smartHits('zubair marinaa'), true)
    && !in_array($smartId, $smartHits('zubair nomatch'), true));
check('smart search company filter applies',
    $labourSvc->search('smart', 'zubair',
        '00000000000000000000000000000000') === []);
// Backfill: labour saved before tokens existed.
$db->exec('DELETE FROM labour_search_tokens');
check('smart search backfills old labour',
    in_array($smartId, $smartHits('zub'), true)
    && (int) $db->query(
        'SELECT COUNT(*) FROM labour_search_tokens'
    )->fetchColumn() > 0);
