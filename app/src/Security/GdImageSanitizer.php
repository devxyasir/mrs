<?php
declare(strict_types=1);

namespace Mrs\Security;

/** GD implementation. Requires ext-gd; fails closed without it. */
final class GdImageSanitizer implements ImageSanitizer
{
    public function reencode(string $path, string $mime): string
    {
        if (!extension_loaded('gd')) {
            throw new UploadRejected('image processing unavailable');
        }
        $image = match ($mime) {
            'image/jpeg' => @imagecreatefromjpeg($path),
            'image/png' => @imagecreatefrompng($path),
            'image/webp' => @imagecreatefromwebp($path),
            default => false,
        };
        if ($image === false) {
            throw new UploadRejected('invalid image');
        }
        $out = $path . '.clean';
        $ok = match ($mime) {
            'image/jpeg' => imagejpeg($image, $out, 90),
            'image/png' => imagepng($image, $out, 6),
            'image/webp' => imagewebp($image, $out, 90),
            default => false,
        };
        // No imagedestroy(): no-op since PHP 8.0 (GdImage is GC'd)
        // and deprecated in PHP 8.5, where the deprecation warning
        // can corrupt JSON responses when display_errors is on.
        unset($image);
        if (!$ok || !is_file($out)) {
            throw new UploadRejected('image re-encode failed');
        }
        return $out;
    }
}
