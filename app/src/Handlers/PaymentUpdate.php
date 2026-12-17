<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Domain\DomainException;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class PaymentUpdate
{
    public const ACTION = 'payment.update';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'id' => ['type' => 'id'],
            'amount' => ['type' => 'amount'],
            'paid_on' => ['type' => 'date'],
            'description' => ['type' => 'description'],
        ])->validate($raw);
        if (!$ctx->services->payments->update(
            $in['id'], $in['amount'], $in['paid_on'], $in['description'],
            $ctx->userId(), $ctx->ip
        )) {
            throw new DomainException('E_NOT_FOUND');
        }
        return ['id' => $in['id']];
    }
}
