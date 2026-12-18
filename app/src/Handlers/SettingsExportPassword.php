<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class SettingsExportPassword
{
    public const ACTION = 'settings.export.password';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $v = Schema::make([
            'admin_password' => ['type' => 'string', 'min' => 1,
                'max' => 1024],
            'current_export_password' => ['type' => 'string',
                'min' => 0, 'max' => 1024, 'optional' => true,
                'nullable' => true],
            'new_export_password' => ['type' => 'string', 'min' => 8,
                'max' => 1024],
        ])->validate($raw);
        $ctx->services->export->setExportPassword(
            $ctx->userId(), $v['admin_password'],
            $v['current_export_password'] ?? null,
            $v['new_export_password'], $ctx->ip
        );
        return ['export_password_set' => true];
    }
}
