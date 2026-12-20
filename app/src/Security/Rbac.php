<?php
declare(strict_types=1);

namespace Mrs\Security;

use RuntimeException;

final class ForbiddenException extends RuntimeException
{
}

/**
 * Central permission matrix (SPEC 9). Deny by default: an action not in
 * the map, or a role not listed for it, is forbidden.
 *
 * File actions are owner-dependent (labour docs: admin/manager/viewer;
 * company docs: admin/manager to view, admin to change; payment proofs:
 * admin/manager/accountant). The map grants the widest set and the file
 * handlers MUST narrow it per owner_type/doc_type before acting.
 * auth.reauth is the one addition to the SPEC 8.5 action list, required
 * by SPEC 9 re-authentication (OPEN-DECISIONS #2).
 */
final class Rbac
{
    public const ROLES = ['admin', 'manager', 'accountant', 'viewer'];

    /** @var array<string, list<string>> */
    private const MAP = [
        'auth.whoami' => ['admin', 'manager', 'accountant', 'viewer'],
        'auth.reauth' => ['admin', 'manager', 'accountant', 'viewer'],
        'dashboard.stats' => ['admin', 'manager', 'accountant', 'viewer'],
        'labour.create' => ['admin', 'manager'],
        'labour.get' => ['admin', 'manager', 'accountant', 'viewer'],
        'labour.update' => ['admin', 'manager'],
        'labour.list' => ['admin', 'manager', 'accountant', 'viewer'],
        'labour.archive' => ['admin', 'manager'],
        'labour.delete' => ['admin'],
        'labour.search' => ['admin', 'manager', 'accountant', 'viewer'],
        'payment.create' => ['admin', 'manager', 'accountant'],
        'payment.list' => ['admin', 'manager', 'accountant'],
        'payment.void' => ['admin'],
        'payment.get' => ['admin', 'manager', 'accountant'],
        'payment.update' => ['admin', 'manager', 'accountant'],
        'payment.delete' => ['admin'],
        'payment.finance' => ['admin', 'manager', 'accountant'],
        // Company names are needed for labour/finance/dashboard
        // filters by every role; changing companies is admin-only.
        'company.list' => ['admin', 'manager', 'accountant', 'viewer'],
        'company.get' => ['admin', 'manager', 'accountant', 'viewer'],
        'company.create' => ['admin'],
        'company.update' => ['admin'],
        'company.archive' => ['admin'],
        'company.delete' => ['admin'],
        'file.upload.begin' => ['admin', 'manager', 'accountant'],
        'file.upload.chunk' => ['admin', 'manager', 'accountant'],
        'file.upload.end' => ['admin', 'manager', 'accountant'],
        'file.upload.abort' => ['admin', 'manager', 'accountant'],
        'file.list' => ['admin', 'manager', 'accountant', 'viewer'],
        'file.download' => ['admin', 'manager', 'accountant', 'viewer'],
        'file.delete' => ['admin', 'manager'],
        'user.create' => ['admin'],
        'user.list' => ['admin'],
        'user.disable' => ['admin'],
        'user.reset' => ['admin'],
        'audit.list' => ['admin'],
        'settings.export.status' => ['admin'],
        'settings.export.password' => ['admin'],
        'settings.export.sql' => ['admin'],
        'settings.import.sql' => ['admin'],
        'settings.backup.status' => ['admin'],
        'settings.backup.create' => ['admin'],
        'settings.backup.download' => ['admin'],
        'settings.backup.delete' => ['admin'],
        'settings.backup.cron_token' => ['admin'],
        // Print reports: every role may generate; the report
        // service narrows by kind/role (payment reports are
        // finance-roles only, viewer lists carry no payments).
        'report.generate' => ['admin', 'manager', 'accountant', 'viewer'],
    ];

    /** Actions that additionally require fresh re-authentication (SPEC 9). */
    private const REAUTH_ACTIONS = [
        'user.create', 'user.disable', 'user.reset',
        'payment.void', 'payment.delete', 'file.delete', 'company.update',
        'company.archive', 'labour.delete', 'company.delete',
    ];

    /** @return list<string> */
    public static function actions(): array
    {
        return array_keys(self::MAP);
    }

    public static function allowed(string $role, string $action): bool
    {
        return isset(self::MAP[$action])
            && in_array($role, self::MAP[$action], true);
    }

    public static function requiresReauth(string $action): bool
    {
        return in_array($action, self::REAUTH_ACTIONS, true);
    }

    /** @throws ForbiddenException */
    public static function assert(string $role, string $action): void
    {
        if (!self::allowed($role, $action)) {
            throw new ForbiddenException('E_FORBIDDEN');
        }
    }
}
