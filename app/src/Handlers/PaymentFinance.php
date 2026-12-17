<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class PaymentFinance
{
    public const ACTION = 'payment.finance';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'search' => ['type' => 'search', 'nullable' => true,
                'optional' => true],
            'company_id' => ['type' => 'id', 'nullable' => true,
                'optional' => true],
            'page' => ['type' => 'int', 'nullable' => true,
                'optional' => true, 'min' => 1, 'max' => 10000],
        ])->validate($raw);
        return $ctx->services->payments->financeList(
            $in['search'] ?? null,
            $in['page'] ?? 1,
            $in['company_id'] ?? null
        );
    }
}
