<?php
declare(strict_types=1);

use Mrs\Domain\DomainException;
use Mrs\Domain\ExportService;
use Mrs\Security\Rbac;

// --- Decrypted SQL export (admin only, two passwords) ---
check('export actions admin only',
    Rbac::allowed('admin', 'settings.export.sql')
    && !Rbac::allowed('manager', 'settings.export.sql')
    && !Rbac::allowed('viewer', 'settings.export.password'));
$exportSvc = new ExportService($db, $fields, $passwords, $audit);
check('export password initially unset',
    $exportSvc->exportPasswordSet() === false);
try {
    $exportSvc->exportSql(1, 'brand new password 9',
        'export-word-123', '127.0.0.1');
    check('export before set refused', false);
} catch (DomainException $e) {
    check('export before set refused',
        $e->getMessage() === 'E_EXPORT_NOT_SET');
}
checkThrows('set export wrong admin password', fn () =>
    $exportSvc->setExportPassword(1, 'wrong admin password', null,
        'export-word-123', '127.0.0.2'));
$exportSvc->setExportPassword(1, 'brand new password 9', null,
    'export-word-123', '127.0.0.1');
check('export password set', $exportSvc->exportPasswordSet());
$storedVerifier = (string) $db->query(
    "SELECT setting_value FROM app_settings
     WHERE setting_key = 'export_password_hash'")->fetchColumn();
check('only verifier stored, not plaintext',
    $storedVerifier !== ''
    && !str_contains($storedVerifier, 'export-word-123'));
try {
    $exportSvc->exportSql(1, 'brand new password 9',
        'wrong-export-word', '127.0.0.3');
    check('wrong export word refused', false);
} catch (DomainException $e) {
    check('wrong export word refused',
        $e->getMessage() === 'E_EXPORT_PASSWORD');
}
try {
    $exportSvc->exportSql(1, 'wrong admin password',
        'export-word-123', '127.0.0.4');
    check('wrong admin password refused', false);
} catch (DomainException $e) {
    check('wrong admin password refused',
        $e->getMessage() === 'E_ADMIN_PASSWORD');
}
$sql = $exportSvc->exportSql(1, 'brand new password 9',
    'export-word-123', '127.0.0.1');
check('export has schema + inserts',
    str_contains($sql, 'CREATE TABLE IF NOT EXISTS `labour`')
    && str_contains($sql, 'INSERT INTO `labour`')
    && str_contains($sql, 'INSERT INTO `payments`')
    && str_contains($sql, 'INSERT INTO `company`')
    && str_contains($sql, 'INSERT INTO `files`'));
check('export contains decrypted labour data',
    str_contains($sql, 'Ahmed Khan')
    || str_contains($sql, 'José Rizal'));
$pwHash = (string) $db->query(
    'SELECT pw_hash FROM users WHERE id = 1')->fetchColumn();
check('export excludes secrets',
    !str_contains($sql, $pwHash)
    && !str_contains($sql, 'pw_hash')
    && !str_contains($sql, 'wrapped_dek')
    && !str_contains($sql, 'token_hash')
    && !str_contains($sql, $storedVerifier));
check('export audited', (int) $db->query(
    "SELECT COUNT(*) FROM audit_log
     WHERE action = 'settings.export.sql' AND outcome = 'ok'"
)->fetchColumn() >= 1);
// Change requires current export password.
checkThrows('change with wrong current refused', fn () =>
    $exportSvc->setExportPassword(1, 'brand new password 9',
        'not-the-current', 'new-export-word-456', '127.0.0.5'));
$exportSvc->setExportPassword(1, 'brand new password 9',
    'export-word-123', 'new-export-word-456', '127.0.0.1');
$sql2 = $exportSvc->exportSql(1, 'brand new password 9',
    'new-export-word-456', '127.0.0.1');
check('export works after password change',
    str_contains($sql2, 'INSERT INTO `users`'));
