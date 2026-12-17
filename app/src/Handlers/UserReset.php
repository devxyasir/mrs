<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Domain\DomainException;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class UserReset
{
    public const ACTION = 'user.reset';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'id' => ['type' => 'id'],
            'password' => ['type' => 'password'],
        ])->validate($raw);
        $ok = $ctx->services->users->resetUser(
            $ctx->userId(), $in['id'], $in['password'], $ctx->ip, $ctx->auth
        );
        if (!$ok) {
            throw new DomainException('E_NOT_FOUND');
        }
        return ['id' => $in['id']];
    }
}
