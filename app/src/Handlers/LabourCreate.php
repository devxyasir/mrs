<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class LabourCreate
{
    public const ACTION = 'labour.create';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'full_name' => ['type' => 'name'],
            'country' => ['type' => 'country'],
            'passport' => ['type' => 'passport'],
            'eid' => ['type' => 'eid', 'nullable' => true],
            'site' => ['type' => 'site'],
            'contact1' => ['type' => 'phone'],
            'contact2' => ['type' => 'phone', 'nullable' => true,
                'optional' => true],
            'company_id' => ['type' => 'id'],
        ])->validate($raw);
        $id = $ctx->services->labour->create($in, $ctx->userId(), $ctx->ip);
        return ['id' => $id];
    }
}
