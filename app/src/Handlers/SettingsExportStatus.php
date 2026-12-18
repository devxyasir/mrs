<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class SettingsExportStatus
{
    public const ACTION = 'settings.export.status';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        Schema::make([])->validate($raw);
        return ['export_password_set' =>
            $ctx->services->export->exportPasswordSet()];
    }
}
