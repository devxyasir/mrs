<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Domain\DomainException;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class LabourUpdate
{
    public const ACTION = 'labour.update';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'id' => ['type' => 'id'],
            'full_name' => ['type' => 'name'],
            'country' => ['type' => 'country'],
            'passport' => ['type' => 'passport'],
            'eid' => ['type' => 'eid', 'nullable' => true],
            'site' => ['type' => 'site'],
            'contact1' => ['type' => 'phone'],
            'contact2' => ['type' => 'phone', 'nullable' => true,
                'optional' => true],
            'company_id' => ['type' => 'id'],
        ])->validate($raw);
        $id = $in['id'];
        unset($in['id']);
        if (!$ctx->services->labour->update($id, $in, $ctx->userId(), $ctx->ip)) {
            throw new DomainException('E_NOT_FOUND');
        }
        return ['id' => $id];
    }
}
