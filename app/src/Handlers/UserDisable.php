<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Domain\DomainException;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class UserDisable
{
    public const ACTION = 'user.disable';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make(['id' => ['type' => 'id']])->validate($raw);
        if (!$ctx->services->users->disableUser(
            $ctx->userId(), $in['id'], $ctx->ip, $ctx->auth
        )) {
            throw new DomainException('E_NOT_FOUND');
        }
        return ['id' => $in['id'], 'status' => 'disabled'];
    }
}
