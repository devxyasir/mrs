<?php
declare(strict_types=1);

namespace Mrs\Security;

/**
 * Upload validation pipeline steps that are pure checks (SPEC 11).
 * Every failure throws UploadRejected; the caller deletes the temp file
 * and audits denied. Client-supplied MIME is never trusted.
 */
final class UploadRejected extends \RuntimeException
{
}

final class UploadGuard
{
    /** doc_type => [extensions, max bytes] */
    public const POLICY = [
        'passport' => [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 10485760],
        'id' => [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 10485760],
        'picture' => [['jpg', 'jpeg', 'png', 'webp'], 5242880],
        'payment_proof' => [['jpg', 'jpeg', 'png', 'webp'], 5242880],
        'ejari' => [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 10485760],
        'trade_licence' => [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 10485760],
        'other' => [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 10485760],
    ];

    private const EXT_TO_MIME = [
        'pdf' => 'application/pdf',
        'jpg' => 'image/jpeg',
        'jpeg' => 'image/jpeg',
        'png' => 'image/png',
        'webp' => 'image/webp',
    ];

    public static function maxBytes(string $docType): int
    {
        if (!isset(self::POLICY[$docType])) {
            throw new UploadRejected('unknown doc type');
        }
        return self::POLICY[$docType][1];
    }

    /**
     * Validate the declared filename; returns its lowercase extension.
     * The name is only ever an encrypted display label (SPEC 11.2).
     */
    public static function declaredExtension(
        string $declaredName,
        string $docType
    ): string {
        if (!isset(self::POLICY[$docType])
            || $declaredName === ''
            || strlen($declaredName) > 255
            || str_contains($declaredName, "\0")
            || str_contains($declaredName, '/')
            || str_contains($declaredName, '\\')
            || str_contains($declaredName, '..')
            || preg_match('/[\x00-\x1F\x7F]/', $declaredName) === 1
            || preg_match('/[\x{202A}-\x{202E}\x{2066}-\x{2069}]/u', $declaredName) === 1) {
            throw new UploadRejected('bad filename');
        }
        $dot = strrpos($declaredName, '.');
        if ($dot === false || $dot === 0) {
            throw new UploadRejected('bad filename');
        }
        $ext = strtolower(substr($declaredName, $dot + 1));
        if (!in_array($ext, self::POLICY[$docType][0], true)) {
            throw new UploadRejected('extension not allowed');
        }
        return $ext;
    }

    /**
     * Detect the real type from content (finfo + magic bytes) and check
     * it matches the declared extension. Returns the detected MIME.
     */
    public static function detectMime(string $path, string $extension): string
    {
        $handle = @fopen($path, 'rb');
        if ($handle === false) {
            throw new UploadRejected('unreadable upload');
        }
        $head = fread($handle, 16);
        fclose($handle);
        if (!is_string($head) || strlen($head) < 4) {
            throw new UploadRejected('empty upload');
        }
        $magicMime = null;
        if (str_starts_with($head, '%PDF-')) {
            $magicMime = 'application/pdf';
        } elseif (str_starts_with($head, "\xFF\xD8\xFF")) {
            $magicMime = 'image/jpeg';
        } elseif (str_starts_with($head, "\x89PNG\r\n\x1A\n")) {
            $magicMime = 'image/png';
        } elseif (strlen($head) >= 12
            && substr($head, 0, 4) === 'RIFF'
            && substr($head, 8, 4) === 'WEBP') {
            $magicMime = 'image/webp';
        }
        if ($magicMime === null) {
            throw new UploadRejected('unknown content type');
        }
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $detected = $finfo !== false ? finfo_file($finfo, $path) : false;
        if ($detected !== $magicMime) {
            throw new UploadRejected('mime mismatch');
        }
        if ((self::EXT_TO_MIME[$extension] ?? null) !== $magicMime) {
            throw new UploadRejected('extension/content mismatch');
        }
        return $magicMime;
    }

    /**
     * Image dimension guard before decode (decompression bomb, SPEC 11.4).
     * @return array{0: int, 1: int} width, height
     */
    public static function imageDimensions(string $path): array
    {
        $size = @getimagesize($path);
        if ($size === false) {
            throw new UploadRejected('invalid image');
        }
        [$width, $height] = $size;
        if ($width < 1 || $height < 1 || $width > 8000 || $height > 8000
            || $width * $height > 40000000) {
            throw new UploadRejected('image too large');
        }
        return [$width, $height];
    }

    /**
     * Cheap PDF active-content filter (SPEC 11.5). Not relied on alone:
     * qpdf structural check + PDF.js scripting-disabled rendering are
     * the other layers. Also bounds page-marker count.
     */
    public static function assertPdfSafe(string $path): void
    {
        $content = @file_get_contents($path);
        if (!is_string($content) || !str_starts_with($content, '%PDF-')) {
            throw new UploadRejected('invalid pdf');
        }
        foreach (['/JavaScript', '/JS', '/Launch', '/EmbeddedFile',
                  '/OpenAction', '/AA', '/RichMedia', '/XFA'] as $marker) {
            if (str_contains($content, $marker)) {
                throw new UploadRejected('active pdf content');
            }
        }
        $pages = preg_match_all('#/Type\s*/Page[^s]#', $content);
        if ($pages !== false && $pages >= 100) {
            throw new UploadRejected('too many pages');
        }
        if (!str_contains(substr($content, -2048), '%%EOF')) {
            throw new UploadRejected('truncated pdf');
        }
    }
}
