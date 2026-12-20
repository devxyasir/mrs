<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class DashboardStats
{
    public const ACTION = 'dashboard.stats';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'company_id' => ['type' => 'id', 'nullable' => true,
                'optional' => true],
        ])->validate($raw);
        // Weekly plain backup trigger: shared hosting has no
        // guaranteed cron, so an admin dashboard load creates
        // the backup when the last one is over 7 days old.
        // Best-effort: a backup failure never breaks the
        // dashboard.
        if ($ctx->role() === 'admin'
            && $ctx->services->backups !== null) {
            try {
                $ctx->services->backups->runIfDue(
                    $ctx->userId(), $ctx->ip, 'weekly'
                );
            } catch (\Throwable) {
                // surfaced in Settings backup status instead
            }
        }
        $stats = $ctx->services->dashboard->stats(
            $ctx->role(), $in['company_id'] ?? null
        );
        if ($ctx->role() === 'admin'
            && $ctx->services->backups !== null) {
            try {
                $stats['backup'] =
                    $ctx->services->backups->status();
            } catch (\Throwable) {
                $stats['backup'] = null;
            }
        }
        return $stats;
    }
}
