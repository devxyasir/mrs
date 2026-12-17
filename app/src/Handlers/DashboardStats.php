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
        return $ctx->services->dashboard->stats(
            $ctx->role(), $in['company_id'] ?? null
        );
    }
}
