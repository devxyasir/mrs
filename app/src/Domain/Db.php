<?php
declare(strict_types=1);

namespace Mrs\Domain;

use PDO;

/** PDO factory (SPEC 3, 6): MySQL, real prepares only. */
final class Db
{
    /**
     * Hosts to try, in order: the configured host first, then the
     * shared-hosting fallbacks. Hostinger databases often live on a
     * separate MySQL hostname; localhost/127.0.0.1 cover the rest.
     * @return list<string>
     */
    public static function candidateHosts(?string $host): array
    {
        $hosts = [];
        foreach ([$host, 'localhost', '127.0.0.1'] as $candidate) {
            if (is_string($candidate) && $candidate !== ''
                && !in_array($candidate, $hosts, true)) {
                $hosts[] = $candidate;
            }
        }
        return $hosts;
    }

    /**
     * @param array{socket?: string, host?: string, port?: int,
     *              dbname: string, username: string, password: string} $config
     */
    public static function connect(array $config): PDO
    {
        return self::connectTryingHosts($config, true)[0];
    }

    /**
     * Connect, trying each candidate host until one works.
     * @param array<string, mixed> $config
     * @return array{0: PDO, 1: ?string} connection + host that worked
     *         (null when a unix socket was used)
     */
    public static function connectTryingHosts(
        array $config,
        bool $withDb
    ): array {
        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ];
        if (!empty($config['socket'])) {
            $dsn = 'mysql:unix_socket=' . $config['socket']
                . ';charset=utf8mb4'
                . ($withDb ? ';dbname=' . $config['dbname'] : '');
            return [new PDO(
                $dsn, $config['username'], $config['password'], $options
            ), null];
        }
        $last = null;
        foreach (self::candidateHosts($config['host'] ?? null) as $host) {
            $dsn = 'mysql:host=' . $host
                . ';port=' . (int) ($config['port'] ?? 3306)
                . ';charset=utf8mb4'
                . ($withDb ? ';dbname=' . $config['dbname'] : '');
            try {
                return [new PDO(
                    $dsn, $config['username'], $config['password'], $options
                ), $host];
            } catch (\PDOException $e) {
                $last = $e;
            }
        }
        throw $last ?? new \PDOException('no database host configured');
    }

    /** Bind a binary value correctly on MySQL and SQLite. */
    public static function bindBlob(\PDOStatement $stmt, string $param, ?string $value): void
    {
        $stmt->bindValue(
            $param,
            $value,
            $value === null ? PDO::PARAM_NULL : PDO::PARAM_LOB
        );
    }
}
