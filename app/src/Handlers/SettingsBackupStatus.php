<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class SettingsBackupStatus
{
    public const ACTION = 'settings.backup.status';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        Schema::make([])->validate($raw);
        $status = $ctx->services->backups->status();
        $status['cron_token_set'] =
            $ctx->services->backups->cronTokenSet();
        return $status;
    }
}
