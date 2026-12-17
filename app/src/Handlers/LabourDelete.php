<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Domain\DomainException;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class LabourDelete
{
    public const ACTION = 'labour.delete';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make(['id' => ['type' => 'id']])->validate($raw);
        $deleted = $ctx->services->labour->delete(
            $in['id'], $ctx->userId(), $ctx->ip
        );
        if ($deleted === null) {
            throw new DomainException('E_NOT_FOUND');
        }
        return ['id' => $in['id'], 'deleted' => true] + $deleted;
    }
}
