<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Domain\DomainException;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class CompanyGet
{
    public const ACTION = 'company.get';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'id' => ['type' => 'id', 'nullable' => true, 'optional' => true],
        ])->validate($raw);
        $company = $ctx->services->company->get($in['id'] ?? null);
        if ($company === null) {
            throw new DomainException('E_NOT_FOUND');
        }
        return $company;
    }
}
