<?php
declare(strict_types=1);

namespace Mrs\Crypto;

/**
 * Master key holder and purpose-key derivation (SPEC 7.1).
 *
 * One 32-byte master key per key_version. Purpose keys are derived with
 * HKDF-SHA256 and are never reused across purposes:
 *   info = "mrs-v1:key:<purpose>", salt = "mrs-v1-master", length 32.
 * Purposes: field, index, wrap, audit, pepper.
 */
final class Kms
{
    public const PURPOSES = ['field', 'index', 'wrap', 'audit', 'pepper'];

    /** @var array<int, string> key_version => 32-byte master key */
    private array $masters;
    private int $currentVersion;
    /** @var array<string, string> cache "version:purpose" => derived key */
    private array $cache = [];

    /** @param array<int, string> $masters key_version => 32-byte master key */
    public function __construct(array $masters, int $currentVersion)
    {
        if ($masters === [] || !isset($masters[$currentVersion])) {
            throw new CryptoException('current key version missing');
        }
        foreach ($masters as $version => $master) {
            if (!is_int($version) || $version < 1 || $version > 65535
                || strlen($master) !== 32) {
                throw new CryptoException('invalid master key');
            }
        }
        $this->masters = $masters;
        $this->currentVersion = $currentVersion;
    }

    /**
     * Load a master key file. Fails closed if the file is missing, the
     * wrong length, or readable by group/other (SPEC 7.1: mode 0400).
     */
    public static function fromFile(string $path, int $version = 1): self
    {
        $perms = @fileperms($path);
        if ($perms === false || ($perms & 0o077) !== 0) {
            throw new CryptoException('master key file permissions too open');
        }
        $master = @file_get_contents($path);
        if ($master === false || strlen($master) !== 32) {
            throw new CryptoException('master key file invalid');
        }
        return new self([$version => $master], $version);
    }

    public function currentVersion(): int
    {
        return $this->currentVersion;
    }

    public function purposeKey(string $purpose, ?int $version = null): string
    {
        if (!in_array($purpose, self::PURPOSES, true)) {
            throw new CryptoException('unknown key purpose');
        }
        $version ??= $this->currentVersion;
        if (!isset($this->masters[$version])) {
            throw new CryptoException('unknown key version');
        }
        $cacheKey = $version . ':' . $purpose;
        if (!isset($this->cache[$cacheKey])) {
            $derived = hash_hkdf(
                'sha256',
                $this->masters[$version],
                32,
                'mrs-v1:key:' . $purpose,
                'mrs-v1-master'
            );
            if (strlen($derived) !== 32) {
                throw new CryptoException('key derivation failed');
            }
            $this->cache[$cacheKey] = $derived;
        }
        return $this->cache[$cacheKey];
    }
}
