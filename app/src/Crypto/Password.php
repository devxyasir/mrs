<?php
declare(strict_types=1);

namespace Mrs\Crypto;

/**
 * Password hashing (SPEC 7.4): pre-hash with the pepper purpose key, then
 * Argon2id. Minimum 12 characters; breached-password list is a local file
 * (top-100k) supplied at deploy time, never fetched over the network.
 */
final class Password
{
    private const OPTIONS = [
        'memory_cost' => 65536,
        'time_cost' => 3,
        'threads' => 1,
    ];
    public const MIN_LENGTH = 12;

    /** @var array<string, true>|null lowercase breached passwords */
    private ?array $breached = null;

    public function __construct(
        private Kms $kms,
        private ?string $breachedListPath = null,
    ) {
    }

    private function preHash(string $password, ?int $keyVersion = null): string
    {
        return base64_encode(hash_hmac(
            'sha256',
            $password,
            $this->kms->purposeKey('pepper', $keyVersion),
            true
        ));
    }

    /** @throws CryptoException if the password breaks policy */
    public function assertPolicy(string $password): void
    {
        if (mb_strlen($password, 'UTF-8') < self::MIN_LENGTH) {
            throw new CryptoException('password too short');
        }
        if ($this->breachedListPath !== null) {
            if ($this->breached === null) {
                $lines = @file(
                    $this->breachedListPath,
                    FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES
                );
                if ($lines === false) {
                    // Fail closed: a configured list that cannot be read
                    // must not silently disable the check.
                    throw new CryptoException('breached list unavailable');
                }
                $this->breached = [];
                foreach ($lines as $line) {
                    $this->breached[mb_strtolower(trim($line), 'UTF-8')] = true;
                }
            }
            if (isset($this->breached[mb_strtolower($password, 'UTF-8')])) {
                throw new CryptoException('password is breached');
            }
        }
    }

    public function hash(string $password): string
    {
        $this->assertPolicy($password);
        $hash = password_hash(
            $this->preHash($password),
            PASSWORD_ARGON2ID,
            self::OPTIONS
        );
        if (!is_string($hash) || $hash === '') {
            throw new CryptoException('password hashing failed');
        }
        return $hash;
    }

    public function verify(string $password, string $hash, ?int $keyVersion = null): bool
    {
        return password_verify($this->preHash($password, $keyVersion), $hash);
    }

    /**
     * Export-password verifier: same pepper + Argon2id, shorter
     * minimum (8) because it is a second factor beside the admin
     * password, not a login credential. Only the hash is stored.
     */
    public function hashExport(string $password): string
    {
        if (mb_strlen($password, 'UTF-8') < 8) {
            throw new CryptoException('export password too short');
        }
        $hash = password_hash(
            $this->preHash($password), PASSWORD_ARGON2ID, self::OPTIONS);
        if (!is_string($hash) || $hash === '') {
            throw new CryptoException('password hashing failed');
        }
        return $hash;
    }

    public function verifyExport(string $password, string $hash): bool
    {
        return password_verify($this->preHash($password), $hash);
    }

    public function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, PASSWORD_ARGON2ID, self::OPTIONS);
    }

    /**
     * A real Argon2id hash of a random value, for timing-equal dummy
     * verification of unknown users (SPEC 9). Generated once per process.
     */
    public function dummyHash(): string
    {
        static $dummy = null;
        if ($dummy === null) {
            $dummy = password_hash(
                $this->preHash(bin2hex(random_bytes(32))),
                PASSWORD_ARGON2ID,
                self::OPTIONS
            );
        }
        return (string) $dummy;
    }
}
