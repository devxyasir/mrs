<?php
declare(strict_types=1);

namespace Mrs\Crypto;

/**
 * Field encryption (SPEC 7.2): AEAD via Aead (XChaCha20-Poly1305
 * version 1 when ext-sodium exists, AES-256-GCM version 2 via
 * OpenSSL otherwise, e.g. Hostinger shared hosting).
 * AAD = "table|column|row_public_id_hex" binds a ciphertext to its row.
 * The key_version lives in the DB row (SPEC 6), not in the blob.
 */
final class FieldCipher
{
    public function __construct(private Kms $kms)
    {
    }

    public static function aad(string $table, string $column, string $rowPublicIdHex): string
    {
        if (!PublicId::isValidHex($rowPublicIdHex)
            || preg_match('/^[a-z_]+$/', $table) !== 1
            || preg_match('/^[a-z0-9_]+$/', $column) !== 1) {
            throw new CryptoException('invalid aad');
        }
        return $table . '|' . $column . '|' . $rowPublicIdHex;
    }

    public function encrypt(string $plaintext, string $aad): string
    {
        return Aead::encryptBlob(
            $this->kms->purposeKey('field'),
            $plaintext,
            $aad
        );
    }

    public function decrypt(string $blob, string $aad, int $keyVersion): string
    {
        return Aead::decryptBlob(
            $this->kms->purposeKey('field', $keyVersion),
            $blob,
            $aad
        );
    }
}
