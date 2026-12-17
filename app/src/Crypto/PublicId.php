<?php
declare(strict_types=1);

namespace Mrs\Crypto;

/** Random 128-bit opaque IDs (SPEC 0.5). Internal PKs never leave server. */
final class PublicId
{
    public static function generateHex(): string
    {
        return bin2hex(random_bytes(16));
    }

    public static function isValidHex(string $hex): bool
    {
        return preg_match('/^[0-9a-f]{32}$/', $hex) === 1;
    }

    public static function hexToBinary(string $hex): string
    {
        if (!self::isValidHex($hex)) {
            throw new CryptoException('invalid public id');
        }
        $bin = hex2bin($hex);
        if ($bin === false || strlen($bin) !== 16) {
            throw new CryptoException('invalid public id');
        }
        return $bin;
    }

    public static function binaryToHex(string $bin): string
    {
        if (strlen($bin) !== 16) {
            throw new CryptoException('invalid public id');
        }
        return bin2hex($bin);
    }
}
