<?php
declare(strict_types=1);

use Mrs\Crypto\Aead;
use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\FileCipher;
use Mrs\Crypto\PublicId;
use Mrs\Install\Installer;

// --- OpenSSL fallback (Hostinger shared hosting: no ext-sodium) ---
// Force AES-256-GCM even where sodium exists; restore afterwards.
Aead::$forceOpenSsl = true;
try {
    check('fallback: sodium reported unavailable when forced',
        Aead::sodiumAvailable() === false);

    $fbAad = FieldCipher::aad('labour', 'full_name_enc', $id);
    $fbBlob = $fields->encrypt('Fallback Person', $fbAad);
    check('fallback: field blob is version 2', ord($fbBlob[0]) === 2);
    check('fallback: field round trip',
        $fields->decrypt($fbBlob, $fbAad, 1) === 'Fallback Person');
    check('fallback: field hides plaintext',
        !str_contains($fbBlob, 'Fallback'));
    checkThrows('fallback: field wrong AAD fails', fn () => $fields->decrypt(
        $fbBlob,
        FieldCipher::aad('labour', 'site_enc', $id),
        1
    ));
    $fbTampered = $fbBlob;
    $fbTampered[20] = chr(ord($fbTampered[20]) ^ 1);
    checkThrows('fallback: field tamper fails',
        fn () => $fields->decrypt($fbTampered, $fbAad, 1));
    checkThrows('fallback: field truncated fails',
        fn () => $fields->decrypt(substr($fbBlob, 0, 20), $fbAad, 1));

    // DEK wrap in fallback mode.
    $fbWrapped = $files->wrapDek($dek, $fileId);
    check('fallback: wrapped dek is version 2', ord($fbWrapped[0]) === 2);
    check('fallback: dek unwrap round trip',
        $files->unwrapDek($fbWrapped, $fileId, 1) === $dek);

    // File stream v2: multi-chunk, empty, exact-chunk boundary.
    $fbPlain = random_bytes(200000);
    $fbIn = fopen('php://temp', 'r+b');
    fwrite($fbIn, $fbPlain);
    rewind($fbIn);
    $fbEnc = fopen('php://temp', 'r+b');
    $files->encryptStream($fbIn, $fbEnc, $dek);
    rewind($fbEnc);
    $fbEncBytes = stream_get_contents($fbEnc);
    check('fallback: file has v2 magic',
        str_starts_with($fbEncBytes, "MRS-FILE-V2\0"));
    rewind($fbEnc);
    $fbOut = fopen('php://temp', 'r+b');
    $files->decryptStream($fbEnc, $fbOut, $dek);
    rewind($fbOut);
    check('fallback: file multi-chunk round trip',
        stream_get_contents($fbOut) === $fbPlain);

    foreach ([0, 65536, 131072] as $fbSize) {
        $p = $fbSize === 0 ? '' : random_bytes($fbSize);
        $i = fopen('php://temp', 'r+b');
        fwrite($i, $p);
        rewind($i);
        $e = fopen('php://temp', 'r+b');
        $files->encryptStream($i, $e, $dek);
        rewind($e);
        $o = fopen('php://temp', 'r+b');
        $files->decryptStream($e, $o, $dek);
        rewind($o);
        check("fallback: file size $fbSize round trip",
            stream_get_contents($o) === $p);
    }

    $fbDecrypt = static function (string $bytes) use ($files, $dek): void {
        $s = fopen('php://temp', 'r+b');
        fwrite($s, $bytes);
        rewind($s);
        $files->decryptStream($s, fopen('php://temp', 'r+b'), $dek);
    };
    // Truncation: drop the final record entirely.
    $fbHeader = 16 + 12;
    $fbRec = static function (string $bytes, int $offset): int {
        return 4 + unpack('N', substr($bytes, $offset, 4))[1];
    };
    $fbOff1 = $fbHeader + $fbRec($fbEncBytes, $fbHeader);
    checkThrows('fallback: truncated file (no final chunk) fails',
        fn () => $fbDecrypt(substr($fbEncBytes, 0, $fbOff1)));
    checkThrows('fallback: truncated mid-chunk fails',
        fn () => $fbDecrypt(substr($fbEncBytes, 0, 50000)));
    // Reorder: swap first two records.
    $fbRec1 = substr($fbEncBytes, $fbHeader, $fbOff1 - $fbHeader);
    $fbOff2 = $fbOff1 + $fbRec($fbEncBytes, $fbOff1);
    $fbRec2 = substr($fbEncBytes, $fbOff1, $fbOff2 - $fbOff1);
    $fbReordered = substr($fbEncBytes, 0, $fbHeader) . $fbRec2 . $fbRec1
        . substr($fbEncBytes, $fbOff2);
    checkThrows('fallback: reordered chunks fail',
        fn () => $fbDecrypt($fbReordered));
    $fbBad = $fbEncBytes;
    $fbBad[100] = chr(ord($fbBad[100]) ^ 1);
    checkThrows('fallback: tampered file fails', fn () => $fbDecrypt($fbBad));
    checkThrows('fallback: trailing data fails',
        fn () => $fbDecrypt($fbEncBytes . 'x'));

    // Full flow in fallback mode: labour + payment + document.
    $fbLabour = $labourSvc->create([
        'full_name' => 'Hostinger Person', 'country' => 'PK',
        'passport' => 'ZZ9999999', 'eid' => null,
        'site' => 'Site 1 Dubai',
        'contact1' => '+971509999999', 'contact2' => null,
        'company_id' => $seedCompanyId,
    ], 1, '127.0.0.1');
    check('fallback: labour round trip',
        $labourSvc->get($fbLabour)['full_name'] === 'Hostinger Person');
    $fbPay = $paymentsSvc->create(
        $fbLabour, 123456, date('Y-m-d'), 'Advance', null, 1, '127.0.0.1'
    );
    $fbItems = $paymentsSvc->list($fbLabour, 1)['items'];
    check('fallback: payment round trip',
        $fbItems[0]['id'] === $fbPay
        && $fbItems[0]['amount_fils'] === 123456);
    $fbUpload = $fileSvc->beginUpload(
        1, 'admin', 'session-fb', 'labour', $fbLabour, 'passport',
        strlen($png), 'passport.png', null, '127.0.0.1', 'Passport'
    );
    $fileSvc->uploadChunk($fbUpload, 0, $png, 'session-fb');
    $fbMeta = $fileSvc->endUpload($fbUpload, 'session-fb', '127.0.0.1');
    $fbDownload = $fileSvc->prepareDownload(
        1, 'admin', $fbMeta['id'], '127.0.0.1'
    );
    check('fallback: document upload/download round trip',
        is_file($fbDownload['temp_path'])
        && str_contains(
            (string) file_get_contents($fbDownload['temp_path']),
            'PNG'
        ));
    unlink($fbDownload['temp_path']);
} finally {
    Aead::$forceOpenSsl = null;
}

// Installer: sodium must not block when openssl is present.
$fbInstaller = new Installer(['root' => sys_get_temp_dir()]);
foreach (['shared', 'vps'] as $fbMode) {
    $fbReq = $fbInstaller->requirements($fbMode);
    $fbSodium = array_values(array_filter(
        $fbReq,
        static fn (array $c): bool => $c['name'] === 'ext-sodium'
    ))[0];
    check("installer sodium not blocking ($fbMode)",
        $fbSodium['ok'] === true && $fbSodium['required'] === false
        || extension_loaded('sodium'));
    if (!extension_loaded('sodium')) {
        check("installer sodium detail explains fallback ($fbMode)",
            str_contains($fbSodium['detail'], 'OpenSSL AES-256-GCM'));
    }
}

// Installer failure categories are safe and specific.
$fbPdo = new PDOException('secret detail', 1045);
check('failure category: db login',
    str_contains(Installer::failureCategory($fbPdo), 'database login failed')
    && !str_contains(Installer::failureCategory($fbPdo), 'secret'));
check('failure category: db not found',
    str_contains(
        Installer::failureCategory(new PDOException('x', 1049)),
        'database not found'
    ));
check('failure category: php error',
    str_contains(
        Installer::failureCategory(new Error('undefined function')),
        'PHP extension'
    ));
