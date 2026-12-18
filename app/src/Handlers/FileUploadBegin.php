<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Crypto\PublicId;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Validation\ValidationException;
use Mrs\Ws\Context;

final class FileUploadBegin
{
    public const ACTION = 'file.upload.begin';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'owner_type' => ['type' => 'enum',
                'values' => ['labour', 'company', 'staged']],
            // Public_id hex, or legacy '1' for the first company.
            'owner_id' => ['type' => 'string', 'min' => 1, 'max' => 32,
                'nullable' => true, 'optional' => true],
            'doc_type' => ['type' => 'enum', 'values' => [
                'passport', 'id', 'picture', 'payment_proof',
                'ejari', 'trade_licence', 'other',
            ]],
            'size' => ['type' => 'int', 'min' => 1, 'max' => 10485760],
            'declared_name' => ['type' => 'string', 'min' => 1, 'max' => 255],
            'expires_on' => ['type' => 'date', 'nullable' => true, 'optional' => true],
            'title' => ['type' => 'title'],
            // Missing-file re-upload: replace this existing record,
            // preserving owner/type/title/expiry server-side.
            'replace_file_id' => ['type' => 'id',
                'nullable' => true, 'optional' => true],
        ])->validate($raw);
        $ownerId = $in['owner_id'] ?? null;
        if ($ownerId !== null && $ownerId !== '1'
            && !PublicId::isValidHex($ownerId)) {
            throw new ValidationException('E_VALIDATION:owner_id');
        }
        $uploadId = $ctx->services->files->beginUpload(
            $ctx->userId(),
            $ctx->role(),
            bin2hex($ctx->session['session_hash']),
            $in['owner_type'],
            $ownerId,
            $in['doc_type'],
            $in['size'],
            $in['declared_name'],
            $in['expires_on'] ?? null,
            $ctx->ip,
            $in['title'],
            $in['replace_file_id'] ?? null
        );
        return ['upload_id' => $uploadId];
    }
}
