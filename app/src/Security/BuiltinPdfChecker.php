<?php
declare(strict_types=1);

namespace Mrs\Security;

/**
 * Shared-hosting PDF check: no qpdf sidecar exists there, so reuse the
 * built-in active-content guard and estimate the page count from page
 * markers. Weaker than qpdf structural parsing (documented in
 * OPEN-DECISIONS #18); only wired in explicit shared mode.
 */
final class BuiltinPdfChecker implements PdfChecker
{
    public function check(string $path): int
    {
        UploadGuard::assertPdfSafe($path);
        $content = @file_get_contents($path);
        if ($content === false) {
            throw new UploadRejected('pdf unreadable');
        }
        $pages = UploadGuard::pdfPageCount(
            UploadGuard::pdfDictionaryText($content)
        );
        $pages = $pages > 0 ? $pages : 1;
        if ($pages > 99) {
            throw new UploadRejected('too many pages');
        }
        return $pages;
    }
}
