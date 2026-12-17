<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class CompanyDelete
{
    public const ACTION = 'company.delete';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make(['id' => ['type' => 'id']])->validate($raw);
        $deleted = $ctx->services->company->delete(
            $in['id'], $ctx->userId(), $ctx->ip
        );
        return ['id' => $in['id'], 'deleted' => true] + $deleted;
    }
}
