<?php
declare(strict_types=1);

namespace Mrs\Ws;

use Mrs\Crypto\CryptoException;

/**
 * P-256 helpers (SPEC 8.3 pitfalls): raw uncompressed points on the wire,
 * ECDSA signatures raw r||s for WebCrypto, DER for OpenSSL.
 */
final class EcKey
{
    /** @return array{private: \OpenSSLAsymmetricKey, public_raw: string} */
    public static function generate(): array
    {
        $key = openssl_pkey_new([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name' => 'prime256v1',
        ]);
        if ($key === false) {
            throw new CryptoException('ec key generation failed');
        }
        return [
            'private' => $key,
            'public_raw' => self::publicRaw($key),
        ];
    }

    public static function publicRaw(\OpenSSLAsymmetricKey $key): string
    {
        $details = openssl_pkey_get_details($key);
        if (!is_array($details) || !isset($details['ec']['x'], $details['ec']['y'])) {
            throw new CryptoException('ec key details unavailable');
        }
        return "\x04"
            . str_pad((string) $details['ec']['x'], 32, "\0", STR_PAD_LEFT)
            . str_pad((string) $details['ec']['y'], 32, "\0", STR_PAD_LEFT);
    }

    /** Raw 65-byte point to PEM SubjectPublicKeyInfo (fixed P-256 prefix). */
    public static function rawToPem(string $raw): string
    {
        if (strlen($raw) !== 65 || $raw[0] !== "\x04") {
            throw new CryptoException('invalid ec public key');
        }
        $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200')
            . $raw;
        return "-----BEGIN PUBLIC KEY-----\n"
            . chunk_split(base64_encode((string) $der), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
    }

    public static function derive(
        string $peerPublicRaw,
        \OpenSSLAsymmetricKey $private
    ): string {
        $peer = openssl_pkey_get_public(self::rawToPem($peerPublicRaw));
        if ($peer === false) {
            throw new CryptoException('invalid peer public key');
        }
        // No key_length argument: deprecated in PHP 8.5 (ignored /
        // truncating); a P-256 shared secret is 32 bytes, and the
        // length check below still fails closed otherwise.
        $secret = openssl_pkey_derive($peer, $private);
        if (!is_string($secret) || strlen($secret) !== 32) {
            throw new CryptoException('ecdh failed');
        }
        return $secret;
    }

    /** Sign data (SHA-256) and return raw r||s for WebCrypto. */
    public static function signRaw(
        string $data,
        \OpenSSLAsymmetricKey $signingKey
    ): string {
        $der = '';
        if (!openssl_sign($data, $der, $signingKey, OPENSSL_ALGO_SHA256)) {
            throw new CryptoException('signing failed');
        }
        return self::derToRaw($der);
    }

    public static function verifyRaw(
        string $data,
        string $rawSignature,
        string $publicRaw
    ): bool {
        $public = openssl_pkey_get_public(self::rawToPem($publicRaw));
        if ($public === false) {
            return false;
        }
        return openssl_verify(
            $data,
            self::rawToDer($rawSignature),
            $public,
            OPENSSL_ALGO_SHA256
        ) === 1;
    }

    public static function derToRaw(string $der): string
    {
        // SEQUENCE { INTEGER r, INTEGER s }
        $offset = 0;
        if (strlen($der) < 8 || ord($der[$offset++]) !== 0x30) {
            throw new CryptoException('invalid signature');
        }
        $seqLen = ord($der[$offset++]);
        if ($seqLen & 0x80) {
            $offset += $seqLen & 0x7F;
        }
        $readInt = static function () use ($der, &$offset): string {
            if (ord($der[$offset++]) !== 0x02) {
                throw new CryptoException('invalid signature');
            }
            $len = ord($der[$offset++]);
            $bytes = substr($der, $offset, $len);
            $offset += $len;
            $bytes = ltrim($bytes, "\0");
            return str_pad($bytes, 32, "\0", STR_PAD_LEFT);
        };
        return $readInt() . $readInt();
    }

    public static function rawToDer(string $raw): string
    {
        if (strlen($raw) !== 64) {
            throw new CryptoException('invalid signature');
        }
        $encodeInt = static function (string $bytes): string {
            $bytes = ltrim($bytes, "\0");
            if ($bytes === '') {
                $bytes = "\0";
            }
            if (ord($bytes[0]) & 0x80) {
                $bytes = "\0" . $bytes;
            }
            return "\x02" . chr(strlen($bytes)) . $bytes;
        };
        $body = $encodeInt(substr($raw, 0, 32))
            . $encodeInt(substr($raw, 32, 32));
        return "\x30" . chr(strlen($body)) . $body;
    }
}
