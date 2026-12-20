<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class CompanyUpdate
{
    public const ACTION = 'company.update';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'id' => ['type' => 'id', 'nullable' => true, 'optional' => true],
            'name' => ['type' => 'string', 'min' => 2, 'max' => 100],
            'owner_name' => ['type' => 'name', 'nullable' => true,
                        'optional' => true],
            'phone' => ['type' => 'string', 'min' => 3, 'max' => 30,
                        'nullable' => true, 'optional' => true],
            'address' => ['type' => 'string', 'min' => 3, 'max' => 200,
                          'nullable' => true, 'optional' => true],
            'licence_no' => ['type' => 'string', 'min' => 3, 'max' => 50,
                             'nullable' => true, 'optional' => true],
            'email' => ['type' => 'string', 'min' => 3, 'max' => 100,
                        'nullable' => true, 'optional' => true],
        ])->validate($raw);
        $id = $ctx->services->company->update($in['id'] ?? null, [
            'name' => $in['name'],
            'owner_name' => $in['owner_name'] ?? '',
            'phone' => $in['phone'] ?? null,
            'address' => $in['address'] ?? null,
            'licence_no' => $in['licence_no'] ?? null,
            'email' => $in['email'] ?? null,
        ], $ctx->userId(), $ctx->ip);
        return ['updated' => true, 'id' => $id];
    }
}
