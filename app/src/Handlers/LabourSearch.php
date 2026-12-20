<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class LabourSearch
{
    public const ACTION = 'labour.search';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'mode' => ['type' => 'enum', 'values' => ['smart', 'id', 'name', 'words', 'contact']],
            'term' => ['type' => 'search'],
            'company_id' => ['type' => 'id', 'nullable' => true,
                'optional' => true],
        ])->validate($raw);
        return ['items' => $ctx->services->labour->search(
            $in['mode'], $in['term'], $in['company_id'] ?? null
        )];
    }
}
