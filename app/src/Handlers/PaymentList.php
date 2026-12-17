<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class PaymentList
{
    public const ACTION = 'payment.list';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'labour_id' => ['type' => 'id', 'optional' => true],
            'page' => ['type' => 'int', 'optional' => true, 'min' => 1, 'max' => 10000],
        ])->validate($raw);
        return $ctx->services->payments->list(
            $in['labour_id'] ?? null,
            $in['page'] ?? 1
        );
    }
}
