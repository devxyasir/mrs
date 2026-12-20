<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;

/**
 * Abandon an in-progress upload (client failure, user cancel).
 * Without this, a failed chunk left persistent upload state on
 * shared hosting that blocked every later upload from the same
 * session with E_UPLOAD_BUSY for up to two hours.
 */
final class FileUploadAbort
{
    public const ACTION = 'file.upload.abort';

    /** @param array<string, mixed> $raw @return array<string, mixed> */
    public function handle(Context $ctx, array $raw): array
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make([
            'upload_id' => ['type' => 'id'],
        ])->validate($raw);
        $ctx->services->files->abortUploadForSession(
            $in['upload_id'],
            bin2hex($ctx->session['session_hash'])
        );
        return ['aborted' => true];
    }
}
