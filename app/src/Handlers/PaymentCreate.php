<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class PaymentCreate
{
    public const ACTION = 'payment.create';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'labour_id' => ['type' => 'id'],
            'amount' => ['type' => 'amount'],
            'paid_on' => ['type' => 'date'],
            'description' => ['type' => 'description'],
            'proof_file_id' => ['type' => 'id', 'nullable' => true, 'optional' => true],
        ])->validate($raw);
        $id = $ctx->services->payments->create(
            $in['labour_id'],
            $in['amount'],
            $in['paid_on'],
            $in['description'],
            $in['proof_file_id'] ?? null,
            $ctx->userId(),
            $ctx->ip
        );
        return ['id' => $id];
    }
}
