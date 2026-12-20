<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class SettingsBackupCreate
{
    public const ACTION = 'settings.backup.create';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        Schema::make([])->validate($raw);
        $created = $ctx->services->backups->create(
            $ctx->userId(), $ctx->ip, 'manual'
        );
        return ['created' => $created,
            'status' => $ctx->services->backups->status()];
    }
}
