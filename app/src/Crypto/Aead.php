<?php
declare(strict_types=1);

namespace Mrs\Crypto;

/**
 * Authenticated encryption with two interchangeable formats, so the
 * system runs on hosts without ext-sodium (e.g. Hostinger shared
 * hosting) as well as on the VPS spec stack:
 *
 *  - version 1: XChaCha20-Poly1305 via libsodium, 24-byte nonce
 *    (SPEC 7.2 original format)
 *  - version 2: AES-256-GCM via OpenSSL, random 12-byte nonce,
 *    16-byte tag appended to the ciphertext
 *
 * Blob format: version(1) | nonce | ciphertext+tag.
 * Encryption prefers sodium when available; decryption dispatches on
 * the version byte, so data written on one host decrypts on the other
 * as long as the needed extension exists. Sodium-format data on a
 * sodium-less host fails closed with a clear error.
 */
final class Aead
{
    public const VERSION_SODIUM = 1;
    public const VERSION_OPENSSL = 2;

    /**
     * Test hook: force the OpenSSL path even when sodium is loaded.
     * Also honoured via env MRS_FORCE_OPENSSL_CRYPTO=1.
     */
    public static ?bool $forceOpenSsl = null;

    public static function sodiumAvailable(): bool
    {
        if (self::$forceOpenSsl === true
            || getenv('MRS_FORCE_OPENSSL_CRYPTO') === '1') {
            return false;
        }
        return extension_loaded('sodium')
            && function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt');
    }

    public static function opensslAvailable(): bool
    {
        return extension_loaded('openssl')
            && function_exists('openssl_encrypt');
    }

    /** Best-effort wipe of a secret string when sodium exists. */
    public static function wipe(string &$secret): void
    {
        if (function_exists('sodium_memzero')) {
            try {
                sodium_memzero($secret);
                return;
            } catch (\Throwable) {
                // fall through to overwrite
            }
        }
        $secret = str_repeat("\0", strlen($secret));
    }

    public static function encryptBlob(
        string $key,
        string $plaintext,
        string $aad
    ): string {
        if (strlen($key) !== 32) {
            throw new CryptoException('invalid key');
        }
        if (self::sodiumAvailable()) {
            $nonce = random_bytes(24);
            $ct = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
                $plaintext,
                $aad,
                $nonce,
                $key
            );
            return chr(self::VERSION_SODIUM) . $nonce . $ct;
        }
        if (!self::opensslAvailable()) {
            throw new CryptoException(
                'no AEAD available: need ext-sodium or ext-openssl'
            );
        }
        $nonce = random_bytes(12);
        $tag = '';
        $ct = openssl_encrypt(
            $plaintext,
            'aes-256-gcm',
            $key,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag,
            $aad,
            16
        );
        if ($ct === false || strlen($tag) !== 16) {
            throw new CryptoException('encryption failed');
        }
        return chr(self::VERSION_OPENSSL) . $nonce . $ct . $tag;
    }

    public static function decryptBlob(
        string $key,
        string $blob,
        string $aad
    ): string {
        if (strlen($key) !== 32 || $blob === '') {
            throw new CryptoException('invalid ciphertext');
        }
        $version = ord($blob[0]);
        if ($version === self::VERSION_SODIUM) {
            if (!extension_loaded('sodium')
                || !function_exists(
                    'sodium_crypto_aead_xchacha20poly1305_ietf_decrypt'
                )) {
                throw new CryptoException(
                    'sodium-format data requires ext-sodium on this host'
                );
            }
            if (strlen($blob) < 1 + 24 + 16) {
                throw new CryptoException('invalid ciphertext');
            }
            $pt = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
                substr($blob, 25),
                $aad,
                substr($blob, 1, 24),
                $key
            );
            if ($pt === false) {
                throw new CryptoException('decryption failed');
            }
            return $pt;
        }
        if ($version === self::VERSION_OPENSSL) {
            if (!self::opensslAvailable()) {
                throw new CryptoException(
                    'openssl-format data requires ext-openssl on this host'
                );
            }
            if (strlen($blob) < 1 + 12 + 16) {
                throw new CryptoException('invalid ciphertext');
            }
            $nonce = substr($blob, 1, 12);
            $tag = substr($blob, -16);
            $ct = substr($blob, 13, -16);
            $pt = openssl_decrypt(
                $ct,
                'aes-256-gcm',
                $key,
                OPENSSL_RAW_DATA,
                $nonce,
                $tag,
                $aad
            );
            if ($pt === false) {
                throw new CryptoException('decryption failed');
            }
            return $pt;
        }
        throw new CryptoException('invalid ciphertext');
    }
}
