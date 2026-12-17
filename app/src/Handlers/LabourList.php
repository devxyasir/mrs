<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class LabourList
{
    public const ACTION = 'labour.list';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'country' => ['type' => 'country', 'nullable' => true,
                'optional' => true],
            'site' => ['type' => 'site', 'nullable' => true,
                'optional' => true],
            'company_id' => ['type' => 'id', 'nullable' => true,
                'optional' => true],
            'page' => ['type' => 'int', 'nullable' => true,
                'optional' => true, 'min' => 1, 'max' => 10000],
        ])->validate($raw);
        return $ctx->services->labour->list(
            $in['country'] ?? null,
            $in['site'] ?? null,
            $in['page'] ?? 1,
            $in['company_id'] ?? null
        );
    }
}
