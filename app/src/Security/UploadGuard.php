<?php
declare(strict_types=1);

namespace Mrs\Security;

/**
 * Upload validation pipeline steps that are pure checks (SPEC 11).
 * Every failure throws UploadRejected carrying a specific, safe
 * E_UPLOAD_* code the UI can explain; the caller deletes the temp
 * file and audits denied. Client-supplied MIME is never trusted.
 */
final class UploadRejected extends \RuntimeException
{
    /** Safe user-facing error code, e.g. E_UPLOAD_PDF_ACTIVE. */
    public readonly string $errorCode;

    public function __construct(string $reason, ?string $errorCode = null)
    {
        parent::__construct($reason);
        $this->errorCode = $errorCode ?? self::codeFor($reason);
    }

    private static function codeFor(string $reason): string
    {
        return match (true) {
            str_contains($reason, 'active pdf'),
            str_contains($reason, 'structural') =>
                'E_UPLOAD_PDF_ACTIVE',
            str_contains($reason, 'encrypted pdf') =>
                'E_UPLOAD_PDF_ENCRYPTED',
            str_contains($reason, 'invalid pdf'),
            str_contains($reason, 'truncated pdf'),
            str_contains($reason, 'pdf unreadable'),
            str_contains($reason, 'too many pages'),
            str_contains($reason, 'page count') =>
                'E_UPLOAD_PDF_INVALID',
            str_contains($reason, 'filename') =>
                'E_UPLOAD_FILENAME',
            str_contains($reason, 'extension'),
            str_contains($reason, 'content type'),
            str_contains($reason, 'mime mismatch'),
            str_contains($reason, 'unknown doc type') =>
                'E_UPLOAD_TYPE',
            str_contains($reason, 'image') => 'E_UPLOAD_IMAGE',
            str_contains($reason, 'malware detected') =>
                'E_UPLOAD_MALWARE',
            str_contains($reason, 'scanner'),
            str_contains($reason, 'scan ') => 'E_UPLOAD_SCANNER',
            str_contains($reason, 'hourly') => 'E_UPLOAD_CAP',
            str_contains($reason, 'size mismatch'),
            str_contains($reason, 'empty upload'),
            str_contains($reason, 'unreadable') =>
                'E_UPLOAD_INCOMPLETE',
            default => 'E_UPLOAD_INVALID',
        };
    }
}

final class UploadGuard
{
    /**
     * doc_type => [extensions, max bytes]. Scanned passport/Ejari
     * PDFs from phone scanners routinely exceed 10 MB, so document
     * types allow 25 MB; pictures/proofs allow 10 MB.
     */
    public const POLICY = [
        'passport' => [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 26214400],
        'id' => [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 26214400],
        'picture' => [['jpg', 'jpeg', 'png', 'webp'], 10485760],
        'payment_proof' => [['jpg', 'jpeg', 'png', 'webp'], 10485760],
        'ejari' => [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 26214400],
        'trade_licence' => [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 26214400],
        'other' => [['pdf', 'jpg', 'jpeg', 'png', 'webp'], 26214400],
    ];

    private const EXT_TO_MIME = [
        'pdf' => 'application/pdf',
        'jpg' => 'image/jpeg',
        'jpeg' => 'image/jpeg',
        'png' => 'image/png',
        'webp' => 'image/webp',
    ];

    /**
     * PDF dictionary names that mean active/embedded content.
     * Matched as whole name tokens in dictionaries only (see
     * assertPdfSafe), never as raw substrings: a raw search rejects
     * ordinary PDFs, e.g. Chrome print-to-PDF font subsets named
     * /AAAAAA+... contain "/AA", Word/LibreOffice PDFs carry a
     * benign destination /OpenAction, and scanned-image stream
     * bytes randomly contain "/JS" or "/AA" sequences.
     */
    private const ACTIVE_PDF_NAMES = [
        'JavaScript', 'JS', 'Launch', 'EmbeddedFile',
        'EmbeddedFiles', 'RichMedia', 'XFA', 'AA', 'SubmitForm',
        'ImportData', 'Sound', 'Movie', 'SetOCGState', 'GoToE',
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
     * The name is only ever an encrypted display label, never a path
     * (SPEC 11.2), so spaces, unicode and dots ("passport..pdf")
     * are fine; separators/control/bidi tricks are not.
     */
    public static function declaredExtension(
        string $declaredName,
        string $docType
    ): string {
        if (!isset(self::POLICY[$docType])) {
            throw new UploadRejected('unknown doc type');
        }
        if ($declaredName === ''
            || mb_strlen($declaredName) > 255
            || str_contains($declaredName, "\0")
            || str_contains($declaredName, '/')
            || str_contains($declaredName, '\\')
            || preg_match('/[\x00-\x1F\x7F]/', $declaredName) === 1
            || preg_match(
                '/[\x{202A}-\x{202E}\x{2066}-\x{2069}]/u',
                $declaredName
            ) === 1) {
            throw new UploadRejected('bad filename');
        }
        $dot = strrpos($declaredName, '.');
        if ($dot === false || $dot === 0) {
            throw new UploadRejected('bad filename');
        }
        $ext = strtolower(trim(substr($declaredName, $dot + 1)));
        if (!in_array($ext, self::POLICY[$docType][0], true)) {
            throw new UploadRejected('extension not allowed');
        }
        return $ext;
    }

    /**
     * Detect the real type from content (magic bytes + finfo) and
     * check it matches the declared extension. Returns the MIME.
     * The PDF header may sit within the first 1024 bytes (PDF spec
     * allows leading junk from some scanners/mail gateways), and
     * finfo builds vary on shared hosting, so a clear %PDF- header
     * is not rejected just because finfo says octet-stream.
     */
    public static function detectMime(string $path, string $extension): string
    {
        $handle = @fopen($path, 'rb');
        if ($handle === false) {
            throw new UploadRejected('unreadable upload');
        }
        $head = fread($handle, 1024);
        fclose($handle);
        if (!is_string($head) || strlen($head) < 4) {
            throw new UploadRejected('empty upload');
        }
        $magicMime = null;
        if (str_contains(substr($head, 0, 1024), '%PDF-')) {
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
        if ((self::EXT_TO_MIME[$extension] ?? null) !== $magicMime) {
            throw new UploadRejected('extension/content mismatch');
        }
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        $detected = $finfo !== false ? finfo_file($finfo, $path) : false;
        $finfoOk = $detected === $magicMime
            || ($magicMime === 'application/pdf' && in_array(
                $detected,
                ['application/octet-stream', 'application/x-pdf',
                 'text/plain', false],
                true
            ));
        if (!$finfoOk) {
            throw new UploadRejected('mime mismatch');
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
     * PDF active-content filter (SPEC 11.5). Scans dictionary name
     * tokens outside stream bodies, plus decompressed object
     * streams where dictionaries can hide; stream bytes (scanned
     * images, fonts, content text) are never substring-searched,
     * which was rejecting normal Chrome/Word/scanner PDFs.
     * A destination-form /OpenAction ([page /XYZ ...], present in
     * nearly every Word/LibreOffice PDF) is allowed; an action
     * form is rejected, and any /JavaScript, /JS, /Launch,
     * /EmbeddedFile, /AA, /XFA etc. name anywhere in a dictionary
     * is rejected. PDF.js scripting-disabled rendering and (VPS)
     * qpdf remain the other layers. Bounds page count too.
     */
    public static function assertPdfSafe(string $path): void
    {
        $content = @file_get_contents($path);
        if (!is_string($content)
            || !str_contains(substr($content, 0, 1024), '%PDF-')) {
            throw new UploadRejected('invalid pdf');
        }
        if (!str_contains(substr($content, -8192), '%%EOF')) {
            throw new UploadRejected('truncated pdf');
        }
        $dict = self::pdfDictionaryText($content);
        $names = self::pdfNames($dict);
        if (isset($names['Encrypt'])) {
            throw new UploadRejected('encrypted pdf');
        }
        foreach (self::ACTIVE_PDF_NAMES as $name) {
            if (isset($names[$name])) {
                throw new UploadRejected('active pdf content');
            }
        }
        if (isset($names['OpenAction'])
            && self::openActionIsAction($dict)) {
            throw new UploadRejected('active pdf content');
        }
        $pages = self::pdfPageCount($dict);
        if ($pages >= 100) {
            throw new UploadRejected('too many pages');
        }
    }

    /** Page count estimate from /Type /Page name pairs. */
    public static function pdfPageCount(string $dictText): int
    {
        $pages = preg_match_all(
            '#/Type\s*/Page(?![A-Za-z0-9])#',
            $dictText
        );
        return is_int($pages) ? $pages : 0;
    }

    /**
     * Content with stream bodies removed, plus the decompressed
     * bodies of object streams (/Type /ObjStm, FlateDecode), whose
     * dictionaries would otherwise be invisible to the name scan.
     * Decompression is size-capped; a stream that fails to inflate
     * contributes nothing (its dictionary header is still scanned).
     */
    public static function pdfDictionaryText(string $content): string
    {
        $out = '';
        $offset = 0;
        $length = strlen($content);
        while ($offset < $length
            && preg_match(
                '/(?<![A-Za-z])stream(\r\n|\n|\r)/',
                $content,
                $m,
                PREG_OFFSET_CAPTURE,
                $offset
            ) === 1) {
            $streamAt = $m[0][1];
            $bodyAt = $streamAt + strlen($m[0][0]);
            $endAt = strpos($content, 'endstream', $bodyAt);
            if ($endAt === false) {
                break;
            }
            $out .= substr($content, $offset, $streamAt - $offset)
                . "stream\n";
            // Dictionary immediately before this stream: look back
            // to the enclosing obj start (bounded).
            $dictStart = max(
                0,
                (int) strrpos(substr($content, 0, $streamAt), 'obj')
            );
            $dict = substr(
                $content,
                $dictStart,
                $streamAt - $dictStart
            );
            if (str_contains($dict, '/ObjStm')
                && str_contains($dict, '/FlateDecode')) {
                $body = rtrim(
                    substr($content, $bodyAt, $endAt - $bodyAt),
                    "\r\n"
                );
                if (strlen($body) <= 5242880) {
                    $plain = @gzuncompress($body, 20971520);
                    if (is_string($plain)) {
                        $out .= "\n" . $plain . "\n";
                    }
                }
            }
            $offset = $endAt + strlen('endstream');
        }
        $out .= substr($content, $offset);
        return $out;
    }

    /**
     * Set of decoded PDF name tokens in dictionary text.
     * @return array<string, true>
     */
    public static function pdfNames(string $dictText): array
    {
        $names = [];
        if (preg_match_all(
            '#/([^\s<>()\[\]{}/%]+)#',
            $dictText,
            $matches
        ) !== false) {
            foreach ($matches[1] as $raw) {
                $decoded = preg_replace_callback(
                    '/#([0-9A-Fa-f]{2})/',
                    static fn (array $m): string =>
                        chr((int) hexdec($m[1])),
                    $raw
                );
                $names[(string) $decoded] = true;
            }
        }
        return $names;
    }

    /**
     * True when /OpenAction holds an action rather than a plain
     * destination. Destination form: /OpenAction [page /XYZ ..]
     * or an indirect reference resolving to such an array.
     * Action form: inline <<...>> dict, a name, or a reference to
     * an action dictionary. Unresolvable references (object in an
     * object stream) are allowed here because any /JavaScript,
     * /Launch etc. inside that object stream is already caught
     * by the name scan over decompressed object streams.
     */
    private static function openActionIsAction(string $dict): bool
    {
        if (preg_match_all(
            '#/OpenAction\s*(\[|<<|\d+\s+\d+\s+R|/[^\s<>()\[\]{}/%]+)#',
            $dict,
            $matches
        ) === false) {
            return false;
        }
        foreach ($matches[1] as $value) {
            if ($value === '[') {
                continue;
            }
            if ($value === '<<' || str_starts_with($value, '/')) {
                return true;
            }
            if (preg_match('/^(\d+)\s+(\d+)\s+R$/', $value, $ref) === 1
                && preg_match(
                    '/(?<![0-9])' . $ref[1] . '\s+' . $ref[2]
                        . '\s+obj\b(.*?)\bendobj/s',
                    $dict,
                    $obj
                ) === 1) {
                $body = trim($obj[1]);
                if (!str_starts_with($body, '[')) {
                    return true;
                }
            }
        }
        return false;
    }
}
