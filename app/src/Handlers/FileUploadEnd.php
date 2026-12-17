<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

final class FileUploadEnd
{
    public const ACTION = 'file.upload.end';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'upload_id' => ['type' => 'id'],
        ])->validate($raw);
        return $ctx->services->files->endUpload(
            $in['upload_id'],
            bin2hex($ctx->session['session_hash']),
            $ctx->ip
        );
    }
}
