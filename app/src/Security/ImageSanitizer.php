<?php
declare(strict_types=1);

namespace Mrs\Security;

/** Image decode/re-encode (SPEC 11.4). Production uses GD. */
interface ImageSanitizer
{
    /**
     * Decode and re-encode an image to a fresh file, stripping EXIF and
     * appended payloads. Returns the output path.
     */
    public function reencode(string $path, string $mime): string;
}
