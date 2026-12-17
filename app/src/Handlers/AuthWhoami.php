<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class AuthWhoami
{
    public const ACTION = 'auth.whoami';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        Schema::make([])->validate($raw);
        return [
            'id' => $ctx->session['public_id'],
            'username' => $ctx->session['username'],
            'role' => $ctx->session['role'],
            'elevated' => $ctx->session['elevated'],
        ];
    }
}
