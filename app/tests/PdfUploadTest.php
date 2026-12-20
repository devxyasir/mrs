<?php
declare(strict_types=1);

use Mrs\Security\BuiltinPdfChecker;
use Mrs\Security\UploadGuard;
use Mrs\Security\UploadRejected;

// Regression suite for the live "PDF upload failed validation"
// bug: normal Chrome print-to-PDF, Word/LibreOffice and phone
// scanner PDFs were rejected by raw substring marker search
// (/AA inside font subset names like /AAAAAA+..., benign
// destination /OpenAction, marker bytes inside scanned-image
// streams). The guard now scans dictionary name tokens only.

$pdfTmp = static function (string $bytes): string {
    $path = tempnam(sys_get_temp_dir(), 'mrs-pdf-');
    file_put_contents($path, $bytes);
    return $path;
};
$pdfOk = static function (string $name, string $bytes) use ($pdfTmp): void {
    $path = $pdfTmp($bytes);
    try {
        UploadGuard::assertPdfSafe($path);
        check($name, true);
    } catch (Throwable) {
        check($name, false);
    } finally {
        @unlink($path);
    }
};
$pdfRejected = static function (
    string $name,
    string $bytes,
    string $code
) use ($pdfTmp): void {
    $path = $pdfTmp($bytes);
    try {
        UploadGuard::assertPdfSafe($path);
        check($name, false);
    } catch (UploadRejected $e) {
        check($name, $e->errorCode === $code);
    } catch (Throwable) {
        check($name, false);
    } finally {
        @unlink($path);
    }
};
$wrap = static fn (string $body): string =>
    "%PDF-1.7\n" . $body . "\ntrailer<</Root 1 0 R>>\n%%EOF\n";

// Chrome print-to-PDF shape: subset font names contain /AA, /JS.
$pdfOk('chrome print pdf font subsets accepted', $wrap(
    '185 0 obj<</Type /FontDescriptor'
    . '/FontName /AAAAAA+LiberationSerif-Bold/Flags 6>>endobj'
    . '186 0 obj<</Type /Font/BaseFont /JSAAAA+Arial'
    . '/Subtype /Type0>>endobj'
    . '1 0 obj<</Type /Catalog/Pages 2 0 R>>endobj'
    . '3 0 obj<</Type /Page/Parent 2 0 R>>endobj'
));
// Word/LibreOffice shape: destination OpenAction.
$pdfOk('word pdf destination openaction accepted', $wrap(
    '77 0 obj<</Type/Catalog/Pages 67 0 R/PageMode/UseOutlines'
    . '/OpenAction[1 0 R /XYZ null null 0]/Lang(en-US)>>endobj'
    . '1 0 obj<</Type /Page>>endobj'
));
$pdfOk('indirect destination openaction accepted', $wrap(
    '1 0 obj<</Type /Catalog/OpenAction 5 0 R>>endobj'
    . '5 0 obj[3 0 R /Fit]endobj'
    . '3 0 obj<</Type /Page>>endobj'
));
// Phone-scanner shape: marker bytes inside an image stream.
$scanBytes = random_bytes(4096) . '/JS/AA/Launch/JavaScript'
    . random_bytes(4096);
$pdfOk('scanned pdf stream bytes accepted', $wrap(
    '1 0 obj<</Type /Page/Resources<</XObject<</Im1 4 0 R>>>>>>endobj'
    . "4 0 obj<</Type /XObject/Subtype /Image/Width 100/Height 100"
    . "/Filter /DCTDecode/Length " . strlen($scanBytes)
    . ">>stream\n" . $scanBytes . "\nendstream endobj"
));
// Visible text mentioning markers is content, not actions.
$pdfOk('pdf text mentioning javascript accepted', $wrap(
    '1 0 obj<</Type /Page/Contents 2 0 R>>endobj'
    . "2 0 obj<</Length 44>>stream\n"
    . 'BT (/JavaScript /Launch notes) Tj ET'
    . "\nendstream endobj"
));
// Header offset + trailing junk after EOF (scanner/mail shapes).
$pdfOk('pdf header offset and trailing junk accepted',
    "junk\n" . $wrap('1 0 obj<</Type /Page>>endobj')
    . str_repeat("\n", 3000));
// Ejari/trade licence shape: links and outlines are fine.
$pdfOk('ejari pdf with uri link accepted', $wrap(
    '1 0 obj<</Type /Catalog/Pages 2 0 R/Outlines 3 0 R>>endobj'
    . '4 0 obj<</Type /Annot/Subtype /Link'
    . '/A<</S /URI/URI (https://example.ae)>> >>endobj'
    . '5 0 obj<</Type /Page>>endobj'
));

// Real active content still rejected, with specific codes.
$pdfRejected('pdf javascript name rejected', $wrap(
    '1 0 obj<</Type /Catalog/OpenAction'
    . '<</S /JavaScript/JS (app.alert(1))>> >>endobj'
), 'E_UPLOAD_PDF_ACTIVE');
$pdfRejected('pdf js action rejected', $wrap(
    '1 0 obj<</AA<</O<</S /JavaScript/JS (x)>> >> >>endobj'
), 'E_UPLOAD_PDF_ACTIVE');
$pdfRejected('pdf launch rejected', $wrap(
    '1 0 obj<</A<</S /Launch/Win<</F (calc.exe)>> >> >>endobj'
), 'E_UPLOAD_PDF_ACTIVE');
$pdfRejected('pdf embedded file rejected', $wrap(
    '1 0 obj<</Names<</EmbeddedFiles<</Names[(x) 2 0 R]>> >> >>endobj'
    . '2 0 obj<</Type /EmbeddedFile>>endobj'
), 'E_UPLOAD_PDF_ACTIVE');
$pdfRejected('pdf xfa rejected', $wrap(
    '1 0 obj<</AcroForm<</XFA 2 0 R>> >>endobj'
), 'E_UPLOAD_PDF_ACTIVE');
$pdfRejected('pdf hex-escaped javascript rejected', $wrap(
    '1 0 obj<</S /Java#53cript/JS (x)>>endobj'
), 'E_UPLOAD_PDF_ACTIVE');
$pdfRejected('pdf action-form openaction rejected', $wrap(
    '1 0 obj<</Type /Catalog/OpenAction 5 0 R>>endobj'
    . '5 0 obj<</S /GoTo/D [1 0 R /Fit]>>endobj'
), 'E_UPLOAD_PDF_ACTIVE');
// Active names hidden in a compressed object stream.
$objStmBody = gzcompress('9 0 <</S /JavaScript/JS (app.alert(1))>>');
$pdfRejected('pdf javascript in object stream rejected', $wrap(
    '1 0 obj<</Type /Catalog>>endobj'
    . '8 0 obj<</Type /ObjStm/N 1/First 4/Filter /FlateDecode'
    . '/Length ' . strlen((string) $objStmBody) . ">>stream\n"
    . $objStmBody . "\nendstream endobj"
), 'E_UPLOAD_PDF_ACTIVE');
$pdfRejected('encrypted pdf rejected with reason',
    "%PDF-1.7\n1 0 obj<</Type /Catalog>>endobj\n"
    . "trailer<</Root 1 0 R/Encrypt 9 0 R>>\n%%EOF\n",
    'E_UPLOAD_PDF_ENCRYPTED');
$pdfRejected('truncated pdf rejected',
    "%PDF-1.7\n1 0 obj<</Type /Page>>endobj\n",
    'E_UPLOAD_PDF_INVALID');
$pdfRejected('non-pdf rejected', "hello world, not a pdf\n%%EOF\n",
    'E_UPLOAD_PDF_INVALID');

// Builtin checker page count ignores stream bytes.
$checkerPath = $pdfTmp($wrap(
    '1 0 obj<</Type /Page>>endobj2 0 obj<</Type /Page>>endobj'
    . "3 0 obj<</Length 20>>stream\n/Type /Page /Type /Page\n"
    . 'endstream endobj'
));
check('builtin checker counts dictionary pages only',
    (new BuiltinPdfChecker())->check($checkerPath) === 2);
@unlink($checkerPath);

// Filename policy: spaces/unicode/dots fine, separators not.
check('unicode pdf filename accepted',
    UploadGuard::declaredExtension(
        'جواز سفر Yasir (copy)..PDF', 'passport'
    ) === 'pdf');
check('spaced pdf filename accepted',
    UploadGuard::declaredExtension(
        'Ejari Certificate 2026.pdf', 'ejari'
    ) === 'pdf');
try {
    UploadGuard::declaredExtension('a/b.pdf', 'passport');
    check('path filename rejected with code', false);
} catch (UploadRejected $e) {
    check('path filename rejected with code',
        $e->errorCode === 'E_UPLOAD_FILENAME');
}
try {
    UploadGuard::declaredExtension('licence.docx', 'trade_licence');
    check('docx rejected with type code', false);
} catch (UploadRejected $e) {
    check('docx rejected with type code',
        $e->errorCode === 'E_UPLOAD_TYPE');
}

// Size policy: scanned documents up to 25 MB.
check('document size cap is 25mb',
    UploadGuard::maxBytes('passport') === 26214400
    && UploadGuard::maxBytes('ejari') === 26214400
    && UploadGuard::maxBytes('picture') === 10485760);

// detectMime: header offset PDF still detected as PDF.
$mimePath = $pdfTmp("junk\n" . $wrap('1 0 obj<</Type /Page>>endobj'));
check('detectMime accepts offset pdf header',
    UploadGuard::detectMime($mimePath, 'pdf') === 'application/pdf');
@unlink($mimePath);
try {
    $mimePath = $pdfTmp($wrap('1 0 obj<</Type /Page>>endobj'));
    UploadGuard::detectMime($mimePath, 'jpg');
    check('pdf named jpg rejected with type code', false);
} catch (UploadRejected $e) {
    check('pdf named jpg rejected with type code',
        $e->errorCode === 'E_UPLOAD_TYPE');
} finally {
    @unlink($mimePath);
}

// --- Upload recovery (live 2026-12-20) ---
// A failed/incomplete upload must never block later uploads from
// the same session, and a retried chunk must be idempotent.
$persistSvc = new \Mrs\Domain\FileService(
    $db, $kms, $fields, new \Mrs\Crypto\FileCipher($kms), $audit, $labourSvc,
    $fakeImages, $fakeScanner, $fakePdf,
    $base . '/storage', $base . '/tmp', $base . '/quarantine', true
);
$recoveryLabourId = $labourSvc->create([
    'full_name' => 'Recovery Person', 'country' => 'PK',
    'passport' => 'RC1234567', 'eid' => null, 'site' => 'Site 1',
    'contact1' => '+971500000099', 'contact2' => null,
    'company_id' => $seedCompanyId,
], 1, '127.0.0.1');
$smallPdf = $wrap('1 0 obj<</Type /Page>>endobj');
$half = intdiv(strlen($smallPdf), 2);
$firstTry = $persistSvc->beginUpload(
    1, 'admin', 'sess-recovery', 'labour', $recoveryLabourId, 'passport',
    strlen($smallPdf), 'passport.pdf', null, '127.0.0.1', 'Passport'
);
$persistSvc->uploadChunk(
    $firstTry, 0, substr($smallPdf, 0, $half), 'sess-recovery'
);
// Simulate failure: client abandons firstTry, starts again.
$secondTry = $persistSvc->beginUpload(
    1, 'admin', 'sess-recovery', 'labour', $recoveryLabourId, 'passport',
    strlen($smallPdf), 'passport.pdf', null, '127.0.0.1', 'Passport'
);
check('new upload supersedes incomplete same-session upload',
    $secondTry !== $firstTry
    && !is_file($base . '/tmp/up-' . $firstTry . '.json'));
$persistSvc->uploadChunk(
    $secondTry, 0, substr($smallPdf, 0, $half), 'sess-recovery'
);
// Lost response: identical chunk retried.
$persistSvc->uploadChunk(
    $secondTry, 0, substr($smallPdf, 0, $half), 'sess-recovery'
);
check('duplicate last chunk is idempotent', true);
try {
    $persistSvc->uploadChunk(
        $secondTry, 0, str_repeat('x', $half), 'sess-recovery'
    );
    check('different payload for old chunk rejected', false);
} catch (Throwable) {
    check('different payload for old chunk rejected', true);
}
$persistSvc->uploadChunk(
    $secondTry, 1, substr($smallPdf, $half), 'sess-recovery'
);
$recovered = $persistSvc->endUpload(
    $secondTry, 'sess-recovery', '127.0.0.1'
);
check('upload completes after recovery',
    ($recovered['mime'] ?? '') === 'application/pdf');
// Explicit abort clears state; wrong session cannot abort.
$abortTry = $persistSvc->beginUpload(
    1, 'admin', 'sess-recovery', 'labour', $recoveryLabourId, 'id',
    strlen($smallPdf), 'id.pdf', null, '127.0.0.1', 'ID'
);
$persistSvc->abortUploadForSession($abortTry, 'other-session');
check('abort from other session ignored',
    is_file($base . '/tmp/up-' . $abortTry . '.json'));
$persistSvc->abortUploadForSession($abortTry, 'sess-recovery');
check('abort clears upload state',
    !is_file($base . '/tmp/up-' . $abortTry . '.json'));
