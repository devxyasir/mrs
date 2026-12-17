<?php
declare(strict_types=1);

namespace Mrs\Ws;

/**
 * Handler result that streams a file after the JSON response
 * (file.download): gateway sends metadata response, then 0x15 chunks
 * of file_id(16) || index(uint32 BE) || data, then deletes temp file.
 */
final class StreamResult
{
    /** @param array<string, mixed> $metadata */
    public function __construct(
        public array $metadata,
        public string $tempPath,
        public string $fileIdHex,
    ) {
    }
}
