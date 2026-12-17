<?php
declare(strict_types=1);

use Mrs\Crypto\BlindIndex;
use Mrs\Crypto\FileCipher;
use Mrs\Domain\CompanyService;
use Mrs\Domain\FileService;
use Mrs\Domain\LabourService;
use Mrs\Security\ImageSanitizer;
use Mrs\Security\MalwareScanner;
use Mrs\Security\PdfChecker;
use Mrs\Security\UploadGuard;
use Mrs\Security\UploadRejected;

// Test doubles for external tools (GD/ClamAV/qpdf absent in workspace;
// production wiring requires the real ones and fails closed).
$fakeImages = new class implements ImageSanitizer {
    public function reencode(string $path, string $mime): string
    {
        // Simulate GD: output only the image, dropping appended payload.
        // For the 1x1 PNG fixture, truncate at IEND.
        $data = (string) file_get_contents($path);
        $iend = strpos($data, 'IEND');
        if ($iend !== false) {
            $data = substr($data, 0, $iend + 8);
        }
        $out = $path . '.clean';
        file_put_contents($out, $data);
        return $out;
    }
};
$fakeScanner = new class implements MalwareScanner {
    public function assertClean(string $path): void
    {
        if (str_contains((string) file_get_contents($path), 'EICAR')) {
            throw new UploadRejected('malware detected');
        }
    }
};
$fakePdf = new class implements PdfChecker {
    public function check(string $path): int
    {
        return 1;
    }
};

// SQLite tables for labour/files (same SQL paths as MySQL).
$db->exec('CREATE TABLE company (
    id INTEGER PRIMARY KEY AUTOINCREMENT, public_id BLOB NOT NULL UNIQUE,
    name_enc BLOB NOT NULL, owner_name_enc BLOB NOT NULL,
    extra_enc BLOB NULL, key_version INTEGER NOT NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    archived_at TEXT NULL)');
$db->exec('CREATE TABLE labour (
    id INTEGER PRIMARY KEY AUTOINCREMENT, public_id BLOB NOT NULL UNIQUE,
    company_id INTEGER NULL,
    full_name_enc BLOB NOT NULL, name_full_idx BLOB NOT NULL,
    country_enc BLOB NOT NULL, country_idx BLOB NOT NULL,
    passport_enc BLOB NOT NULL, passport_idx BLOB NOT NULL UNIQUE,
    eid_enc BLOB NULL, eid_idx BLOB NULL UNIQUE,
    site_enc BLOB NOT NULL, site_idx BLOB NOT NULL,
    contact1_enc BLOB NULL, contact1_idx BLOB NULL,
    contact2_enc BLOB NULL, contact2_idx BLOB NULL,
    key_version INTEGER NOT NULL, created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    deleted_at TEXT NULL)');
$db->exec('CREATE TABLE labour_name_tokens (
    labour_id INTEGER NOT NULL, token_idx BLOB NOT NULL,
    PRIMARY KEY (labour_id, token_idx))');
$db->exec('CREATE TABLE files (
    id INTEGER PRIMARY KEY AUTOINCREMENT, public_id BLOB NOT NULL UNIQUE,
    owner_type TEXT NOT NULL, owner_id INTEGER NOT NULL,
    doc_type TEXT NOT NULL, title_enc BLOB NOT NULL, mime TEXT NOT NULL,
    size_bytes INTEGER NOT NULL, rel_path TEXT NOT NULL,
    wrapped_dek BLOB NOT NULL, key_version INTEGER NOT NULL,
    expires_on TEXT NULL, created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL, deleted_at TEXT NULL)');

$blindIndex = new BlindIndex($kms);
$labourSvc = new LabourService($db, $kms, $fields, $blindIndex, $audit);
// Seed the first company; every labour record belongs to a company.
$companySvc = new CompanyService($db, $kms, $fields, $audit);
$seedCompanyId = $companySvc->create([
    'name' => 'Seed Company', 'owner_name' => 'Seed Owner',
    'phone' => null, 'address' => null, 'licence_no' => null,
    'email' => null,
], 1, '127.0.0.1');
$base = sys_get_temp_dir() . '/mrs-test-' . bin2hex(random_bytes(4));
mkdir($base . '/storage', 0700, true);
mkdir($base . '/tmp', 0700, true);
mkdir($base . '/quarantine', 0700, true);
$fileSvc = new FileService(
    $db, $kms, $fields, new FileCipher($kms), $audit, $labourSvc,
    $fakeImages, $fakeScanner, $fakePdf,
    $base . '/storage', $base . '/tmp', $base . '/quarantine'
);

// --- Labour CRUD ---
$labourId = $labourSvc->create([
    'full_name' => 'Ahmed Khan', 'country' => 'PK',
    'passport' => 'AB1234567', 'eid' => '784198012345671',
    'site' => 'Site 4 Dubai',
    'contact1' => '+971501234567', 'contact2' => '+923001234567',
    'company_id' => $seedCompanyId,
], 1, '127.0.0.1');
check('labour created', strlen($labourId) === 32);
$record = $labourSvc->get($labourId);
check('labour decrypted', $record !== null
    && $record['full_name'] === 'Ahmed Khan'
    && $record['passport'] === 'AB1234567'
    && $record['company_id'] === $seedCompanyId
    && $record['company_name'] === 'Seed Company');
$rawRow = $db->query('SELECT full_name_enc FROM labour')->fetch();
check('labour name encrypted at rest',
    !str_contains((string) $rawRow['full_name_enc'], 'Ahmed'));
checkThrows('duplicate passport rejected', fn () => $labourSvc->create([
    'full_name' => 'Other Person', 'country' => 'PK',
    'passport' => 'AB1234567', 'eid' => null, 'site' => 'Site 9',
    'contact1' => '+971500000001', 'contact2' => null,
    'company_id' => $seedCompanyId,
], 1, '127.0.0.1'));
checkThrows('labour without company rejected', fn () => $labourSvc->create([
    'full_name' => 'No Company', 'country' => 'PK',
    'passport' => 'ZZ1234567', 'eid' => null, 'site' => 'Site 9',
    'contact1' => '+971500000003', 'contact2' => null,
], 1, '127.0.0.1'));
checkThrows('duplicate eid rejected', fn () => $labourSvc->create([
    'full_name' => 'Other Person', 'country' => 'PK',
    'passport' => 'CD7654321', 'eid' => '784198012345671',
    'site' => 'Site 9',
    'contact1' => '+971500000002', 'contact2' => null,
    'company_id' => $seedCompanyId,
], 1, '127.0.0.1'));
$list = $labourSvc->list('PK', null, 1);
check('list filter country', $list['total'] === 1);
check('list filter no match', $labourSvc->list('IN', null, 1)['total'] === 0);
check('list filter site exact',
    $labourSvc->list(null, 'site 4 dubai', 1)['total'] === 1);
check('update labour', $labourSvc->update($labourId, [
    'full_name' => 'Ahmed Khan', 'country' => 'PK',
    'passport' => 'AB1234567', 'eid' => '784198012345671',
    'site' => 'Site 7 Sharjah',
    'contact1' => '+971501234567', 'contact2' => null,
    'company_id' => $seedCompanyId,
], 1, '127.0.0.1'));
check('updated site', $labourSvc->get($labourId)['site'] === 'Site 7 Sharjah');

// --- Upload guard corpus (SPEC 16.2 subset) ---
foreach (['shell.php', 'shell.php.jpg.php', '.htaccess', 'shell.phtml',
          'shell.phar', 'x.svg', 'a/b.jpg', '..\\x.jpg', "x\0.jpg"] as $bad) {
    // shell.php.jpg has a valid last extension; content check catches it.
    if ($bad === 'shell.php.jpg.php') {
        checkThrows('upload name rejected: ' . $bad,
            fn () => UploadGuard::declaredExtension($bad, 'passport'));
        continue;
    }
    checkThrows('upload name rejected: ' . $bad,
        fn () => UploadGuard::declaredExtension($bad, 'passport'));
}
check('upload name ok',
    UploadGuard::declaredExtension('Passport Scan.JPG', 'passport') === 'jpg');
checkThrows('pdf not allowed for picture',
    fn () => UploadGuard::declaredExtension('x.pdf', 'picture'));

// 1x1 PNG fixture.
$png = base64_decode(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII='
);
$uploadPng = static function (
    string $name,
    string $bytes,
    string $docType = 'passport',
    string $role = 'manager'
) use ($fileSvc, $labourId): array {
    $uploadId = $fileSvc->beginUpload(
        1, $role, 'session-a', 'labour', $labourId, $docType,
        strlen($bytes), $name, null, '127.0.0.1',
        ucfirst($docType) . ' document'
    );
    $fileSvc->uploadChunk($uploadId, 0, $bytes, 'session-a');
    return $fileSvc->endUpload($uploadId, 'session-a', '127.0.0.1');
};

$fileMeta = $uploadPng('passport.png', $png);
check('png upload stored', $fileMeta['mime'] === 'image/png');
$stored = glob($base . '/storage/labour/*/*/*/*.bin');
check('stored file is .bin ciphertext', $stored !== []
    && !str_contains((string) file_get_contents($stored[0]), 'PNG'));
$download = $fileSvc->prepareDownload(1, 'viewer', $fileMeta['id'], '127.0.0.1');
check('viewer can download labour doc',
    file_get_contents($download['temp_path']) === $png);
unlink($download['temp_path']);
checkThrows('accountant cannot download labour doc',
    fn () => $fileSvc->prepareDownload(1, 'accountant', $fileMeta['id'], '127.0.0.1'));
check('file list', count($fileSvc->listFiles('manager', 'labour', $labourId)) === 1);

// Polyglot: PNG with appended PHP must be stripped by re-encode.
$poly = $uploadPng('id.png', $png . '<?php echo 1; ?>', 'id');
$dl2 = $fileSvc->prepareDownload(1, 'manager', $poly['id'], '127.0.0.1');
check('polyglot payload stripped',
    !str_contains((string) file_get_contents($dl2['temp_path']), '<?php'));
unlink($dl2['temp_path']);

// Content/extension mismatch and script content rejected, temp cleaned.
checkThrows('html renamed png rejected',
    fn () => $uploadPng('x.png', '<html><script>1</script></html>'));
checkThrows('php renamed jpg rejected',
    fn () => $uploadPng('shell.jpg', '<?php system($_GET["c"]);'));
checkThrows('eicar in pdf rejected and quarantined', fn () => $uploadPng(
    'x.pdf', "%PDF-1.4\nEICAR\n%%EOF"
));
check('quarantine holds rejected file',
    glob($base . '/quarantine/*.bin') !== []);
check('tmp cleaned after rejects',
    glob($base . '/tmp/*.part') === [] || glob($base . '/tmp/*.part') === false);

// PDF: clean minimal PDF passes guard; active content rejected.
$cleanPdf = "%PDF-1.4\n1 0 obj<</Type /Page>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF";
$pdfMeta = $uploadPng('licence.pdf', $cleanPdf, 'passport');
check('pdf upload stored', $pdfMeta['mime'] === 'application/pdf');
checkThrows('pdf with javascript rejected', fn () => $uploadPng(
    'x.pdf',
    "%PDF-1.4\n<</JavaScript (app.alert(1))>>\n%%EOF"
));
checkThrows('pdf with launch rejected', fn () => $uploadPng(
    'x.pdf',
    "%PDF-1.4\n<</Launch /Win>>\n%%EOF"
));

// Chunk order / size enforcement.
$upId = $fileSvc->beginUpload(
    1, 'manager', 'session-a', 'labour', $labourId, 'picture',
    strlen($png), 'pic.png', null, '127.0.0.1', 'Picture'
);
checkThrows('chunk out of order rejected',
    fn () => $fileSvc->uploadChunk($upId, 1, $png, 'session-a'));
$fileSvc->abortUpload($upId);
checkThrows('viewer cannot upload',
    fn () => $uploadPng('x.png', $png, 'passport', 'viewer'));

// Delete (soft) removes storage file.
check('delete file', $fileSvc->deleteFile(1, 'manager', $fileMeta['id'], '127.0.0.1'));
checkThrows('deleted file not downloadable',
    fn () => $fileSvc->prepareDownload(1, 'manager', $fileMeta['id'], '127.0.0.1'));

// Archive hides record from get/list/search.
check('archive labour', $labourSvc->archive($labourId, 1, '127.0.0.1'));
check('archived not in get', $labourSvc->get($labourId) === null);
check('archived not in list', $labourSvc->list(null, null, 1)['total'] === 0);
