<?php
declare(strict_types=1);

use Mrs\Security\ForbiddenException;
use Mrs\Security\Rbac;

// Generated authorisation matrix (SPEC 9, 16.2): every action x role.
$expected = [
    'auth.whoami' => ['admin', 'manager', 'accountant', 'viewer'],
    'auth.reauth' => ['admin', 'manager', 'accountant', 'viewer'],
    'dashboard.stats' => ['admin', 'manager', 'accountant', 'viewer'],
    'labour.create' => ['admin', 'manager'],
    'labour.get' => ['admin', 'manager', 'accountant', 'viewer'],
    'labour.update' => ['admin', 'manager'],
    'labour.list' => ['admin', 'manager', 'accountant', 'viewer'],
    'labour.search' => ['admin', 'manager', 'accountant', 'viewer'],
    'labour.archive' => ['admin', 'manager'],
    'labour.delete' => ['admin'],
    'payment.create' => ['admin', 'manager', 'accountant'],
    'payment.list' => ['admin', 'manager', 'accountant'],
    'payment.void' => ['admin'],
    'payment.get' => ['admin', 'manager', 'accountant'],
    'payment.update' => ['admin', 'manager', 'accountant'],
    'payment.delete' => ['admin'],
    'payment.finance' => ['admin', 'manager', 'accountant'],
    'file.upload.begin' => ['admin', 'manager', 'accountant'],
    'file.upload.chunk' => ['admin', 'manager', 'accountant'],
    'file.upload.end' => ['admin', 'manager', 'accountant'],
    'file.upload.abort' => ['admin', 'manager', 'accountant'],
    'file.list' => ['admin', 'manager', 'accountant', 'viewer'],
    'file.download' => ['admin', 'manager', 'accountant', 'viewer'],
    'file.delete' => ['admin', 'manager'],
    'company.list' => ['admin', 'manager', 'accountant', 'viewer'],
    'company.get' => ['admin', 'manager', 'accountant', 'viewer'],
    'company.create' => ['admin'],
    'company.update' => ['admin'],
    'company.archive' => ['admin'],
    'company.delete' => ['admin'],
    'user.create' => ['admin'],
    'user.list' => ['admin'],
    'user.disable' => ['admin'],
    'user.reset' => ['admin'],
    'audit.list' => ['admin'],
    'report.generate' => ['admin', 'manager', 'accountant', 'viewer'],
    'settings.export.status' => ['admin'],
    'settings.export.password' => ['admin'],
    'settings.export.sql' => ['admin'],
    'settings.import.sql' => ['admin'],
    'settings.backup.status' => ['admin'],
    'settings.backup.create' => ['admin'],
    'settings.backup.download' => ['admin'],
    'settings.backup.delete' => ['admin'],
    'settings.backup.cron_token' => ['admin'],
];
$matrixOk = true;
foreach ($expected as $action => $roles) {
    foreach (Rbac::ROLES as $role) {
        $allowed = true;
        try {
            Rbac::assert($role, $action);
        } catch (ForbiddenException) {
            $allowed = false;
        }
        if ($allowed !== in_array($role, $roles, true)) {
            $matrixOk = false;
            fwrite(STDERR, "matrix mismatch: $role $action\n");
        }
    }
}
check('authorisation matrix action x role', $matrixOk);
check('matrix covers all actions',
    array_diff(Rbac::actions(), array_keys($expected)) === []);
