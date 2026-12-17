<?php
declare(strict_types=1);

namespace Mrs\Security;

/** qpdf structural check via sidecar (SPEC 11.5, OPEN-DECISIONS #8). */
interface PdfChecker
{
    /** Structural check; returns page count. Throws UploadRejected. */
    public function check(string $path): int;
}
