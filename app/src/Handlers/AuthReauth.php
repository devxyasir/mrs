<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\ForbiddenException;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class AuthReauth
{
    public const ACTION = 'auth.reauth';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'password' => ['type' => 'password'],
        ])->validate($raw);
        $ok = $ctx->auth->reauthSession(
            $ctx->session, $in['password'], $ctx->ip
        );
        if (!$ok) {
            throw new ForbiddenException('E_AUTH');
        }
        $ctx->refreshSession();
        return ['elevated' => true];
    }
}
