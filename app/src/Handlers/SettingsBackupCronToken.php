<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class SettingsBackupCronToken
{
    public const ACTION = 'settings.backup.cron_token';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        Schema::make([])->validate($raw);
        return ['token' => $ctx->services->backups
            ->generateCronToken($ctx->userId(), $ctx->ip)];
    }
}
