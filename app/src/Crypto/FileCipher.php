<?php
declare(strict_types=1);

namespace Mrs\Crypto;

/**
 * File encryption (SPEC 7.5): per-file random 32-byte DEK.
 *
 * Two content formats, distinguished by a 16-byte magic prefix:
 *  - legacy (sodium): secretstream header (24 bytes) || chunks,
 *    no magic prefix (original SPEC format)
 *  - version 2 (OpenSSL, for hosts without ext-sodium such as
 *    Hostinger shared hosting): magic(16) | base_nonce(12) ||
 *    records of length(4 BE) | AES-256-GCM ciphertext+tag.
 *    Chunk nonce = base_nonce with the chunk index XORed into the
 *    last 8 bytes; AAD binds magic, base_nonce, chunk index and a
 *    final-chunk flag, so truncation, tampering and reordering are
 *    all detected.
 *
 * The DEK is wrapped with K_wrap via Aead (versioned blob,
 * AAD = file public_id hex) and stored in files.wrapped_dek.
 */
final class FileCipher
{
    public const CHUNK_BYTES = 65536;
    private const MAGIC_V2 = "MRS-FILE-V2\0\0\0\0\0";

    public function __construct(private Kms $kms)
    {
    }

    public static function generateDek(): string
    {
        return random_bytes(32);
    }

    public function wrapDek(string $dek, string $filePublicIdHex): string
    {
        if (strlen($dek) !== 32 || !PublicId::isValidHex($filePublicIdHex)) {
            throw new CryptoException('invalid dek wrap input');
        }
        return Aead::encryptBlob(
            $this->kms->purposeKey('wrap'),
            $dek,
            $filePublicIdHex
        );
    }

    public function unwrapDek(
        string $wrapped,
        string $filePublicIdHex,
        int $keyVersion
    ): string {
        if (!PublicId::isValidHex($filePublicIdHex)) {
            throw new CryptoException('invalid wrapped dek');
        }
        $dek = Aead::decryptBlob(
            $this->kms->purposeKey('wrap', $keyVersion),
            $wrapped,
            $filePublicIdHex
        );
        if (strlen($dek) !== 32) {
            throw new CryptoException('dek unwrap failed');
        }
        return $dek;
    }

    /**
     * Encrypt a stream. $in and $out are open stream resources.
     * @param resource $in
     * @param resource $out
     */
    public function encryptStream($in, $out, string $dek): void
    {
        if (strlen($dek) !== 32) {
            throw new CryptoException('invalid dek');
        }
        if (Aead::sodiumAvailable()) {
            $this->encryptStreamSodium($in, $out, $dek);
            return;
        }
        if (!Aead::opensslAvailable()) {
            throw new CryptoException(
                'no AEAD available: need ext-sodium or ext-openssl'
            );
        }
        $this->encryptStreamOpenssl($in, $out, $dek);
    }

    /**
     * Decrypt a stream, verifying every chunk tag and the final
     * marker. Truncation or tampering throws; partial output must be
     * discarded by the caller (write to temp, rename only on success).
     * @param resource $in
     * @param resource $out
     */
    public function decryptStream($in, $out, string $dek): void
    {
        if (strlen($dek) !== 32) {
            throw new CryptoException('invalid dek');
        }
        $prefix = self::readExact($in, strlen(self::MAGIC_V2));
        if ($prefix === self::MAGIC_V2) {
            $this->decryptStreamOpenssl($in, $out, $dek);
            return;
        }
        // Legacy secretstream: $prefix is the first 16 header bytes.
        if (!extension_loaded('sodium')
            || !function_exists(
                'sodium_crypto_secretstream_xchacha20poly1305_init_pull'
            )) {
            throw new CryptoException(
                'sodium-format file requires ext-sodium on this host'
            );
        }
        $header = $prefix . self::readExact($in, 24 - strlen($prefix));
        if (strlen($header) !== 24) {
            throw new CryptoException('invalid encrypted file');
        }
        $this->decryptStreamSodium($in, $out, $dek, $header);
    }

    /** @param resource $in @param resource $out */
    private function encryptStreamSodium($in, $out, string $dek): void
    {
        [$state, $header] =
            sodium_crypto_secretstream_xchacha20poly1305_init_push($dek);
        self::writeAll($out, $header);
        while (true) {
            $chunk = fread($in, self::CHUNK_BYTES);
            if ($chunk === false) {
                throw new CryptoException('read failed');
            }
            $isLast = feof($in);
            $tag = $isLast
                ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL
                : SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE;
            self::writeAll(
                $out,
                sodium_crypto_secretstream_xchacha20poly1305_push(
                    $state,
                    $chunk,
                    '',
                    $tag
                )
            );
            if ($isLast) {
                break;
            }
        }
    }

    /** @param resource $in @param resource $out */
    private function decryptStreamSodium(
        $in,
        $out,
        string $dek,
        string $header
    ): void {
        $state =
            sodium_crypto_secretstream_xchacha20poly1305_init_pull(
                $header,
                $dek
            );
        $chunkSize = self::CHUNK_BYTES
            + SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES;
        $sawFinal = false;
        while (true) {
            $chunk = fread($in, $chunkSize);
            if ($chunk === false || $chunk === '') {
                break;
            }
            $result = sodium_crypto_secretstream_xchacha20poly1305_pull(
                $state,
                $chunk
            );
            if ($result === false) {
                throw new CryptoException('file decryption failed');
            }
            [$plain, $tag] = $result;
            self::writeAll($out, $plain);
            if ($tag
                === SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL) {
                $sawFinal = true;
                break;
            }
        }
        if (!$sawFinal) {
            throw new CryptoException('truncated encrypted file');
        }
    }

    /** @param resource $in @param resource $out */
    private function encryptStreamOpenssl($in, $out, string $dek): void
    {
        $baseNonce = random_bytes(12);
        self::writeAll($out, self::MAGIC_V2 . $baseNonce);
        // Read one chunk ahead so the final flag can be bound in AAD.
        $chunk = fread($in, self::CHUNK_BYTES);
        if ($chunk === false) {
            throw new CryptoException('read failed');
        }
        $index = 0;
        while (true) {
            $next = feof($in) ? false : fread($in, self::CHUNK_BYTES);
            if ($next === false && !feof($in)) {
                throw new CryptoException('read failed');
            }
            $isFinal = $next === false || $next === '';
            $tag = '';
            $ct = openssl_encrypt(
                $chunk,
                'aes-256-gcm',
                $dek,
                OPENSSL_RAW_DATA,
                self::chunkNonce($baseNonce, $index),
                $tag,
                self::chunkAad($baseNonce, $index, $isFinal),
                16
            );
            if ($ct === false || strlen($tag) !== 16) {
                throw new CryptoException('encryption failed');
            }
            $record = $ct . $tag;
            self::writeAll($out, pack('N', strlen($record)) . $record);
            if ($isFinal) {
                break;
            }
            $chunk = $next;
            $index++;
        }
    }

    /** @param resource $in @param resource $out */
    private function decryptStreamOpenssl($in, $out, string $dek): void
    {
        if (!Aead::opensslAvailable()) {
            throw new CryptoException(
                'openssl-format file requires ext-openssl on this host'
            );
        }
        $baseNonce = self::readExact($in, 12);
        if (strlen($baseNonce) !== 12) {
            throw new CryptoException('invalid encrypted file');
        }
        $index = 0;
        while (true) {
            $lenBytes = self::readExact($in, 4);
            if ($lenBytes === '') {
                throw new CryptoException('truncated encrypted file');
            }
            if (strlen($lenBytes) !== 4) {
                throw new CryptoException('truncated encrypted file');
            }
            $length = unpack('N', $lenBytes)[1];
            if ($length < 16 || $length > self::CHUNK_BYTES + 16) {
                throw new CryptoException('invalid encrypted file');
            }
            $record = self::readExact($in, $length);
            if (strlen($record) !== $length) {
                throw new CryptoException('truncated encrypted file');
            }
            $ct = substr($record, 0, -16);
            $tag = substr($record, -16);
            $nonce = self::chunkNonce($baseNonce, $index);
            // Final flag is bound in AAD but not transmitted; the tag
            // verifies only for the flag the writer used. A missing
            // final chunk is caught by EOF without a final record.
            $plain = openssl_decrypt(
                $ct,
                'aes-256-gcm',
                $dek,
                OPENSSL_RAW_DATA,
                $nonce,
                $tag,
                self::chunkAad($baseNonce, $index, false)
            );
            $isFinal = false;
            if ($plain === false) {
                $plain = openssl_decrypt(
                    $ct,
                    'aes-256-gcm',
                    $dek,
                    OPENSSL_RAW_DATA,
                    $nonce,
                    $tag,
                    self::chunkAad($baseNonce, $index, true)
                );
                $isFinal = $plain !== false;
            }
            if ($plain === false) {
                throw new CryptoException('file decryption failed');
            }
            self::writeAll($out, $plain);
            if ($isFinal) {
                if (self::readExact($in, 1) !== '') {
                    throw new CryptoException(
                        'trailing data after final chunk'
                    );
                }
                return;
            }
            $index++;
        }
    }

    private static function chunkNonce(string $baseNonce, int $index): string
    {
        $tail = substr($baseNonce, 4, 8);
        $indexBytes = pack('J', $index);
        // pack('J') is machine order; normalise to big-endian.
        if (pack('S', 1) === "\x01\x00") {
            $indexBytes = strrev($indexBytes);
        }
        return substr($baseNonce, 0, 4) . ($tail ^ $indexBytes);
    }

    private static function chunkAad(
        string $baseNonce,
        int $index,
        bool $isFinal
    ): string {
        return self::MAGIC_V2 . $baseNonce . pack('NN', 0, $index)
            . ($isFinal ? "\x01" : "\x00");
    }

    /** @param resource $in */
    private static function readExact($in, int $bytes): string
    {
        $data = '';
        while (strlen($data) < $bytes) {
            $part = fread($in, $bytes - strlen($data));
            if ($part === false || $part === '') {
                break;
            }
            $data .= $part;
        }
        return $data;
    }

    /** @param resource $out */
    private static function writeAll($out, string $data): void
    {
        $offset = 0;
        $length = strlen($data);
        while ($offset < $length) {
            $written = fwrite($out, substr($data, $offset));
            if ($written === false || $written === 0) {
                throw new CryptoException('write failed');
            }
            $offset += $written;
        }
    }
}
