<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Domain\ImportService;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class SettingsImportSql
{
    public const ACTION = 'settings.import.sql';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $v = Schema::make([
            'admin_password' => ['type' => 'string', 'min' => 1,
                'max' => 1024],
            'export_password' => ['type' => 'string', 'min' => 1,
                'max' => 1024],
            'sql' => ['type' => 'string', 'min' => 1,
                'max' => ImportService::MAX_BYTES],
            'mode' => ['type' => 'enum',
                'values' => ['replace', 'merge']],
            'confirm' => ['type' => 'bool'],
        ])->validate($raw);
        if (($v['confirm'] ?? false) !== true) {
            throw new \Mrs\Domain\DomainException('E_VALIDATION');
        }
        return $ctx->services->import->importSql(
            $ctx->userId(), $v['admin_password'],
            $v['export_password'], $v['sql'], $v['mode'], $ctx->ip
        );
    }
}
