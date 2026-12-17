<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class UserCreate
{
    public const ACTION = 'user.create';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'username' => ['type' => 'username'],
            'password' => ['type' => 'password'],
            'role' => ['type' => 'enum',
                'values' => ['admin', 'manager', 'accountant', 'viewer']],
        ])->validate($raw);
        $created = $ctx->services->users->createUser(
            $ctx->userId(), $in['username'], $in['password'],
            $in['role'], $ctx->ip
        );
        return ['id' => $created['public_id']];
    }
}
