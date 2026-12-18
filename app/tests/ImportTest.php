<?php
declare(strict_types=1);

use Mrs\Crypto\BlindIndex;
use Mrs\Domain\DomainException;
use Mrs\Domain\ImportService;
use Mrs\Security\Rbac;

// --- Database import / encrypted backup round-trips ---
check('import action admin only',
    Rbac::allowed('admin', 'settings.import.sql')
    && !Rbac::allowed('manager', 'settings.import.sql'));
$importSvc = new ImportService(
    $db, $kms, $fields, new BlindIndex($kms), $passwords, $audit,
    $exportSvc
);
$adminPw = 'brand new password 9';
// Earlier suites tamper one audit row on purpose; chain state
// must simply be preserved, not magically repaired.
$chainBefore = $audit->verifyChain();
$exportPw = 'new-export-word-456';
$counts = static function () use ($db): array {
    $out = [];
    foreach (['company', 'labour', 'payments', 'files'] as $table) {
        $out[$table] = (int) $db->query(
            "SELECT COUNT(*) FROM $table")->fetchColumn();
    }
    return $out;
};
$before = $counts();
check('seed data present for import tests',
    $before['company'] >= 1 && $before['labour'] >= 1
    && $before['payments'] >= 1);

$plainSql = $exportSvc->exportSql(1, $adminPw, $exportPw,
    '127.0.0.1', 'decrypted');
check('decrypted export marked + plain amounts',
    str_contains($plainSql, 'MRS-FORMAT: decrypted-v1')
    && str_contains($plainSql, '`amount_aed`'));
$encSql = $exportSvc->exportSql(1, $adminPw, $exportPw,
    '127.0.0.1', 'encrypted');
check('encrypted export marked + raw columns + master.key warning',
    str_contains($encSql, 'MRS-FORMAT: encrypted-v1')
    && str_contains($encSql, '`full_name_enc`')
    && str_contains($encSql, 'master.key')
    && !str_contains($encSql, 'INSERT INTO `sessions`')
    && !str_contains($encSql, 'INSERT INTO `enrolment_tokens`'));
check('encrypted export has no plain labour name',
    !str_contains($encSql, 'Ahmed Khan')
    && !str_contains($encSql, 'José Rizal'));

// Wrong passwords blocked, nothing changed.
try {
    $importSvc->importSql(1, $adminPw, 'wrong-export-word',
        $plainSql, 'replace', '127.0.0.9');
    check('import wrong export password blocked', false);
} catch (DomainException $e) {
    check('import wrong export password blocked',
        $e->getMessage() === 'E_EXPORT_PASSWORD');
}
check('data unchanged after wrong password', $counts() === $before);

// Malicious / unknown SQL rejected, nothing changed.
foreach ([
    "DROP TABLE labour;",
    "INSERT INTO `users` (`username`, `pw_hash`) VALUES ('x','y');",
    "INSERT INTO `labour` (`full_name`) VALUES ((SELECT 1));",
    "UPDATE users SET role='admin';",
    "INSERT INTO `sessions` (`token_hash`) VALUES (X'00');",
] as $i => $bad) {
    try {
        $importSvc->importSql(1, $adminPw, $exportPw, $bad,
            'merge', '127.0.0.1');
        check("malicious import $i rejected", false);
    } catch (DomainException $e) {
        check("malicious import $i rejected",
            $e->getMessage() === 'E_IMPORT');
    }
}
check('data unchanged after malicious imports',
    $counts() === $before);

// Decrypted round-trip: wipe via replace import of own export.
$report = $importSvc->importSql(1, $adminPw, $exportPw, $plainSql,
    'replace', '127.0.0.1');
check('decrypted replace counts match',
    $report['format'] === 'decrypted'
    && $counts() === $before);
$searchable = $db->query(
    'SELECT COUNT(*) FROM labour_name_tokens')->fetchColumn();
check('name tokens rebuilt', (int) $searchable >= 1);
$anyLabour = $db->query(
    'SELECT public_id FROM labour WHERE deleted_at IS NULL LIMIT 1'
)->fetchColumn();
$record = $labourSvc->get(bin2hex((string) $anyLabour));
check('imported labour decrypts + readable',
    $record !== null && ($record['full_name'] ?? '') !== ''
    && ($record['passport'] ?? '') !== '');
$found = $labourSvc->search('id', (string) $record['passport']);
check('imported labour exact-searchable by passport',
    count($found) >= 1);
$finance = $paymentsSvc->financeList(null, 1);
check('finance totals readable after import',
    isset($finance['grand_total_aed']));

// Merge same file again: duplicates skipped, counts stable.
$merge = $importSvc->importSql(1, $adminPw, $exportPw, $plainSql,
    'merge', '127.0.0.1');
check('merge duplicates skipped',
    $merge['skipped_duplicates'] >= 1 && $counts() === $before);

// Encrypted round-trip: replace restore is identical in counts
// and data still decrypts with the same master key.
$encReport = $importSvc->importSql(1, $adminPw, $exportPw, $encSql,
    'replace', '127.0.0.1');
check('encrypted replace counts match',
    $encReport['format'] === 'encrypted' && $counts() === $before);
$record2 = $labourSvc->get(bin2hex((string) $anyLabour));
check('encrypted-restored labour decrypts',
    $record2 !== null
    && $record2['full_name'] === $record['full_name']);
check('admin account preserved through imports',
    (int) $db->query(
        "SELECT COUNT(*) FROM users WHERE id = 1 AND role = 'admin'
         AND status = 'active'")->fetchColumn() === 1);
check('import audited', (int) $db->query(
    "SELECT COUNT(*) FROM audit_log
     WHERE action = 'settings.import.sql' AND outcome = 'ok'"
)->fetchColumn() >= 1);
check('audit chain state preserved',
    $audit->verifyChain() === $chainBefore);
