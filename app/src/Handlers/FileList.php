<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Crypto\PublicId;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Validation\ValidationException;
use Mrs\Ws\Context;

final class FileList
{
    public const ACTION = 'file.list';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'owner_type' => ['type' => 'enum',
                'values' => ['labour', 'company']],
            // Public_id hex, or legacy '1' for the first company.
            'owner_id' => ['type' => 'string', 'min' => 1, 'max' => 32,
                'nullable' => true, 'optional' => true],
            'search' => ['type' => 'search', 'optional' => true],
        ])->validate($raw);
        $ownerId = $in['owner_id'] ?? null;
        if ($ownerId !== null && $ownerId !== '1'
            && !PublicId::isValidHex($ownerId)) {
            throw new ValidationException('E_VALIDATION:owner_id');
        }
        $items = $ctx->services->files->listFiles(
            $ctx->role(),
            $in['owner_type'],
            $ownerId
        );
        if (isset($in['search'])) {
            // Company document search (SPEC 1): exact-ish match on the
            // decrypted title or doc type, filtered server-side.
            $term = strtolower($in['search']);
            $items = array_values(array_filter(
                $items,
                static fn (array $item): bool =>
                    str_contains(strtolower((string) $item['title']), $term)
                    || str_contains(
                        strtolower((string) $item['doc_type']), $term
                    )
            ));
        }
        return ['items' => $items];
    }
}
