<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Domain\DomainException;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class PaymentGet
{
    public const ACTION = 'payment.get';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'id' => ['type' => 'id'],
        ])->validate($raw);
        $payment = $ctx->services->payments->get($in['id']);
        if ($payment === null) {
            throw new DomainException('E_NOT_FOUND');
        }
        return $payment;
    }
}
