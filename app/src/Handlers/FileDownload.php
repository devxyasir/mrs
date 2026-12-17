<?php
declare(strict_types=1);

namespace Mrs\Handlers;

use Mrs\Security\Rbac;
use Mrs\Validation\Schema;
use Mrs\Ws\Context;
use Mrs\Ws\StreamResult;

final class FileDownload
{
    public const ACTION = 'file.download';

    /** @param array<string, mixed> $raw */
    public function handle(Context $ctx, array $raw): StreamResult
    {
        Rbac::assert($ctx->role(), self::ACTION);
        $in = Schema::make(['id' => ['type' => 'id']])->validate($raw);
        $prepared = $ctx->services->files->prepareDownload(
            $ctx->userId(), $ctx->role(), $in['id'], $ctx->ip
        );
        $metadata = $prepared['metadata'];
        $metadata['chunks'] = (int) ceil(
            max(1, (int) $metadata['size_bytes']) / 65536
        );
        return new StreamResult($metadata, $prepared['temp_path'], $in['id']);
    }
}
