<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class SettingsBackupDownload
{
    public const ACTION = 'settings.backup.download';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $v = Schema::make([
            'name' => ['type' => 'string', 'min' => 1, 'max' => 64],
            'admin_password' => ['type' => 'string', 'min' => 1,
                'max' => 1024],
            'export_password' => ['type' => 'string', 'min' => 1,
                'max' => 1024],
        ])->validate($raw);
        return [
            'filename' => $v['name'],
            'sql' => $ctx->services->backups->download(
                $ctx->userId(), $v['admin_password'],
                $v['export_password'], $v['name'], $ctx->ip
            ),
        ];
    }
}
