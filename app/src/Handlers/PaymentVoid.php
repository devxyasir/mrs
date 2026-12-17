<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Domain\DomainException;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class PaymentVoid
{
    public const ACTION = 'payment.void';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'id' => ['type' => 'id'],
            'reason' => ['type' => 'description'],
        ])->validate($raw);
        if (!$ctx->services->payments->void(
            $in['id'], $in['reason'], $ctx->userId(), $ctx->ip
        )) {
            throw new DomainException('E_NOT_FOUND');
        }
        return ['id' => $in['id'], 'status' => 'voided'];
    }
}
