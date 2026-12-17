<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Domain\DomainException;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class LabourGet
{
    public const ACTION = 'labour.get';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make(['id' => ['type' => 'id']])->validate($raw);
        $record = $ctx->services->labour->get($in['id'], false, true);
        if ($record === null) {
            throw new DomainException('E_NOT_FOUND');
        }
        return $record;
    }
}
