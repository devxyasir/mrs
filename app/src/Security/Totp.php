<?php
declare(strict_types=1);

namespace Mrs\Security;

/** RFC 6238 TOTP, SHA-1, 30s step, 6 digits (SPEC 9). */
final class Totp
{
    public const STEP_SECONDS = 30;

    public static function generateSecret(): string
    {
        return random_bytes(20);
    }

    public static function base32Encode(string $bytes): string
    {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $bits = 0;
        $value = 0;
        $out = '';
        foreach (str_split($bytes) as $char) {
            $value = ($value << 8) | ord($char);
            $bits += 8;
            while ($bits >= 5) {
                $out .= $alphabet[($value >> ($bits - 5)) & 31];
                $bits -= 5;
            }
        }
        if ($bits > 0) {
            $out .= $alphabet[($value << (5 - $bits)) & 31];
        }
        return $out;
    }

    public static function codeAt(string $secret, int $timestamp): string
    {
        $counter = intdiv($timestamp, self::STEP_SECONDS);
        $binary = pack('J', $counter);
        // pack('J') is machine order; force big-endian 64-bit.
        $binary = pack('NN', ($counter >> 32) & 0xFFFFFFFF, $counter & 0xFFFFFFFF);
        $hash = hash_hmac('sha1', $binary, $secret, true);
        $offset = ord($hash[19]) & 0x0F;
        $code = ((ord($hash[$offset]) & 0x7F) << 24)
            | (ord($hash[$offset + 1]) << 16)
            | (ord($hash[$offset + 2]) << 8)
            | ord($hash[$offset + 3]);
        return str_pad((string) ($code % 1000000), 6, '0', STR_PAD_LEFT);
    }

    /**
     * Verify a code with +/-1 step drift. Returns the matched step so the
     * caller can reject replay of the same step (SPEC 16.2), or null.
     */
    public static function verify(
        string $secret,
        string $code,
        int $timestamp,
        int $lastUsedStep = 0
    ): ?int {
        if (preg_match('/^[0-9]{6}$/', $code) !== 1) {
            return null;
        }
        $current = intdiv($timestamp, self::STEP_SECONDS);
        foreach ([$current - 1, $current, $current + 1] as $step) {
            if ($step <= $lastUsedStep) {
                continue;
            }
            $expected = self::codeAt($secret, $step * self::STEP_SECONDS);
            if (hash_equals($expected, $code)) {
                return $step;
            }
        }
        return null;
    }
}
