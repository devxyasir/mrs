<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class SettingsExportSql
{
    public const ACTION = 'settings.export.sql';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $v = Schema::make([
            'admin_password' => ['type' => 'string', 'min' => 1,
                'max' => 1024],
            'export_password' => ['type' => 'string', 'min' => 1,
                'max' => 1024],
            'kind' => ['type' => 'enum',
                'values' => ['decrypted', 'encrypted'],
                'optional' => true],
        ])->validate($raw);
        $kind = $v['kind'] ?? 'decrypted';
        $sql = $ctx->services->export->exportSql(
            $ctx->userId(), $v['admin_password'],
            $v['export_password'], $ctx->ip, $kind
        );
        return [
            'filename' => 'mrs-' . $kind . '-export-'
                . date('Ymd-His') . '.sql',
            'sql' => $sql,
        ];
    }
}
