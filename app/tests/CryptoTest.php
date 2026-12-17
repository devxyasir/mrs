<?php
declare(strict_types=1);

use Mrs\Crypto\BlindIndex;
use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\FileCipher;
use Mrs\Crypto\Kms;
use Mrs\Crypto\Password;
use Mrs\Crypto\PublicId;

// --- Kms (SPEC 7.1) ---
$master = random_bytes(32);
$kms = new Kms([1 => $master], 1);
check('purpose keys differ', $kms->purposeKey('field') !== $kms->purposeKey('index'));
check('purpose key is 32 bytes', strlen($kms->purposeKey('wrap')) === 32);
check('purpose derivation deterministic',
    $kms->purposeKey('audit') === (new Kms([1 => $master], 1))->purposeKey('audit'));
checkThrows('short master rejected', fn () => new Kms([1 => 'short'], 1));
checkThrows('unknown purpose rejected', fn () => $kms->purposeKey('nope'));
checkThrows('unknown version rejected', fn () => $kms->purposeKey('field', 9));

// --- PublicId (SPEC 0.5) ---
$id = PublicId::generateHex();
check('public id format', PublicId::isValidHex($id));
check('public id round trip', PublicId::binaryToHex(PublicId::hexToBinary($id)) === $id);
check('sequential id invalid', !PublicId::isValidHex('123'));
check('uppercase id invalid', !PublicId::isValidHex(strtoupper($id)));

// --- FieldCipher (SPEC 7.2, 16.2 AAD binding) ---
$fields = new FieldCipher($kms);
$aad = FieldCipher::aad('labour', 'full_name_enc', $id);
$blob = $fields->encrypt('Ahmed Khan', $aad);
check('field round trip', $fields->decrypt($blob, $aad, 1) === 'Ahmed Khan');
check('ciphertext hides plaintext', !str_contains($blob, 'Ahmed'));
check('random nonce: same plaintext differs',
    $fields->encrypt('Ahmed Khan', $aad) !== $blob);
$otherAad = FieldCipher::aad('labour', 'full_name_enc', PublicId::generateHex());
checkThrows('ciphertext moved to another row fails',
    fn () => $fields->decrypt($blob, $otherAad, 1));
$otherCol = FieldCipher::aad('labour', 'site_enc', $id);
checkThrows('ciphertext moved to another column fails',
    fn () => $fields->decrypt($blob, $otherCol, 1));
$tampered = $blob;
$tampered[strlen($tampered) - 1] = chr(ord($tampered[strlen($tampered) - 1]) ^ 1);
checkThrows('bit flip fails', fn () => $fields->decrypt($tampered, $aad, 1));
checkThrows('truncated blob fails',
    fn () => $fields->decrypt(substr($blob, 0, 10), $aad, 1));
// Key rotation: old version still decrypts, new version encrypts.
$kms2 = new Kms([1 => $master, 2 => random_bytes(32)], 2);
$fields2 = new FieldCipher($kms2);
check('old key version decrypts after rotation',
    $fields2->decrypt($blob, $aad, 1) === 'Ahmed Khan');
$blob2 = $fields2->encrypt('Ahmed Khan', $aad);
check('new key version decrypts', $fields2->decrypt($blob2, $aad, 2) === 'Ahmed Khan');
checkThrows('wrong key version fails', fn () => $fields2->decrypt($blob2, $aad, 1));

// --- BlindIndex (SPEC 7.3, 16.2 search normalisation) ---
$index = new BlindIndex($kms);
check('index is 32 bytes', strlen($index->indexText('Ahmed Khan')) === 32);
check('case/whitespace normalised',
    $index->indexText('  ahmed   KHAN ') === $index->indexText('Ahmed Khan'));
check('diacritics folded',
    $index->indexText('José') === $index->indexText('JOSE'));
check('partial name does not match full name',
    $index->indexText('Ahmed') !== $index->indexText('Ahmed Khan'));
check('id dashes/spaces stripped',
    $index->indexId('784-1980-1234567-1') === $index->indexId('784198012345671'));
check('id case normalised',
    $index->indexId('ab1234567') === $index->indexId('AB1234567'));
$tokens = $index->nameTokenIndexes('Ahmed Khan Ahmed');
check('name tokens de-duplicated', count($tokens) === 2);
check('word token matches single-word index',
    in_array($index->indexText('Khan'), $tokens, true));

// --- Password (SPEC 7.4) ---
$passwords = new Password($kms);
$hash = $passwords->hash('correct horse battery');
check('argon2id hash', str_starts_with($hash, '$argon2id$'));
check('password verifies', $passwords->verify('correct horse battery', $hash));
check('wrong password fails', !$passwords->verify('wrong horse battery', $hash));
checkThrows('short password rejected', fn () => $passwords->hash('short'));
$listPath = tempnam(sys_get_temp_dir(), 'mrs-breached-');
file_put_contents($listPath, "Password1234\nletmein12345\n");
$withList = new Password($kms, $listPath);
checkThrows('breached password rejected', fn () => $withList->hash('password1234'));
unlink($listPath);
checkThrows('missing breached list fails closed',
    fn () => (new Password($kms, '/nonexistent/list.txt'))->hash('a long enough password'));

// --- FileCipher (SPEC 7.5) ---
$files = new FileCipher($kms);
$dek = FileCipher::generateDek();
$fileId = PublicId::generateHex();
$wrapped = $files->wrapDek($dek, $fileId);
check('dek wrap round trip', $files->unwrapDek($wrapped, $fileId, 1) === $dek);
checkThrows('dek unwrap with wrong file id fails',
    fn () => $files->unwrapDek($wrapped, PublicId::generateHex(), 1));

$plain = random_bytes(200000); // spans multiple 64 KiB chunks
$in = fopen('php://temp', 'r+b');
fwrite($in, $plain);
rewind($in);
$enc = fopen('php://temp', 'r+b');
$files->encryptStream($in, $enc, $dek);
rewind($enc);
$encBytes = stream_get_contents($enc);
check('encrypted file hides plaintext', !str_contains($encBytes, substr($plain, 0, 64)));
rewind($enc);
$out = fopen('php://temp', 'r+b');
$files->decryptStream($enc, $out, $dek);
rewind($out);
check('file round trip multi-chunk', stream_get_contents($out) === $plain);

// Empty file round trip.
$emptyIn = fopen('php://temp', 'r+b');
$emptyEnc = fopen('php://temp', 'r+b');
$files->encryptStream($emptyIn, $emptyEnc, $dek);
rewind($emptyEnc);
$emptyOut = fopen('php://temp', 'r+b');
$files->decryptStream($emptyEnc, $emptyOut, $dek);
rewind($emptyOut);
check('empty file round trip', stream_get_contents($emptyOut) === '');

// Tampered and truncated files fail.
$bad = $encBytes;
$bad[100] = chr(ord($bad[100]) ^ 1);
$badIn = fopen('php://temp', 'r+b');
fwrite($badIn, $bad);
rewind($badIn);
checkThrows('tampered file fails',
    fn () => $files->decryptStream($badIn, fopen('php://temp', 'r+b'), $dek));
$truncIn = fopen('php://temp', 'r+b');
fwrite($truncIn, substr($encBytes, 0, 50000));
rewind($truncIn);
checkThrows('truncated file fails',
    fn () => $files->decryptStream($truncIn, fopen('php://temp', 'r+b'), $dek));
checkThrows('wrong dek fails', function () use ($files, $encBytes): void {
    $s = fopen('php://temp', 'r+b');
    fwrite($s, $encBytes);
    rewind($s);
    $files->decryptStream($s, fopen('php://temp', 'r+b'), FileCipher::generateDek());
});
