<?php
declare(strict_types=1);

namespace Mrs\Http;

/**
 * Subfolder base path detection (shared hosting, e.g. public_html/mrs/).
 * Returns '' at domain root or '/mrs' (no trailing slash) in a subfolder,
 * so every URL, cookie path and redirect can be base-prefixed and the
 * same package works at root and in any subfolder name.
 */
final class BasePath
{
    /** @param array<string, mixed> $server typically $_SERVER */
    public static function detect(array $server): string
    {
        $preset = $server['MRS_BASE_PATH'] ?? null;
        if (is_string($preset)) {
            return self::normalise($preset);
        }
        $script = $server['SCRIPT_NAME'] ?? '';
        if (!is_string($script) || $script === '') {
            return '';
        }
        $dir = str_replace('\\', '/', dirname($script));
        return self::normalise($dir);
    }

    public static function normalise(string $path): string
    {
        $path = '/' . trim(str_replace('\\', '/', $path), '/');
        if ($path === '/' || $path === '/.') {
            return '';
        }
        // Only plain path segments; anything odd falls back to root.
        if (preg_match('#^/[A-Za-z0-9._~/-]+$#', $path) !== 1
            || str_contains($path, '..')) {
            return '';
        }
        return rtrim($path, '/');
    }

    /** Strip the base prefix from a request path: /mrs/api -> /api. */
    public static function strip(string $path, string $base): string
    {
        if ($base === '') {
            return $path;
        }
        if ($path === $base) {
            return '/';
        }
        if (str_starts_with($path, $base . '/')) {
            return substr($path, strlen($base));
        }
        return $path;
    }
}
