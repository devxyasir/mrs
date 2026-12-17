<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class AuditList
{
    public const ACTION = 'audit.list';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'from' => ['type' => 'date', 'optional' => true],
            'to' => ['type' => 'date', 'optional' => true],
            'actor_id' => ['type' => 'id', 'optional' => true],
            'action' => ['type' => 'string', 'min' => 3, 'max' => 64,
                         'optional' => true],
            'page' => ['type' => 'int', 'optional' => true,
                       'min' => 1, 'max' => 10000],
        ])->validate($raw);
        return $ctx->audit->listEntries(
            $in['from'] ?? null,
            $in['to'] ?? null,
            $in['actor_id'] ?? null,
            $in['action'] ?? null,
            $in['page'] ?? 1
        );
    }
}
