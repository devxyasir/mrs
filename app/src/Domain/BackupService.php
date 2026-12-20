<?php
declare(strict_types=1);

namespace Mrs\Domain;

use PDO;

/**
 * Weekly unencrypted (decrypted) database backups kept on the
 * server, per owner request. Plain SQL in the same decrypted-v1
 * format as Settings export, so any backup restores through
 * Settings > Import. Files live in backups/ behind deny-all
 * .htaccess (and the root rewrite rules), are written 0600 with
 * timestamped names, and retention keeps the last 8.
 *
 * Trigger: shared hosting has no guaranteed cron, so the
 * dashboard load runs runIfDue() (last backup older than 7 days
 * or none). Settings also has Backup now, and
 * app/tools/weekly-backup.php can be wired to hPanel cron.
 *
 * The plain SQL contains sensitive personal/financial data but
 * never password hashes, session tokens, TOTP/recovery secrets,
 * wrapped file keys, blind indexes or the master key (the
 * decrypted export format excludes all of those). Downloading
 * or deleting a backup requires admin + export password.
 */
final class BackupService
{
    public const RETENTION = 8;
    public const INTERVAL_SECONDS = 604800; // 7 days
    private const NAME_PATTERN =
        '/^mrs-backup-(\d{8})-(\d{6})\.sql$/';
    private const TOKEN_SETTING = 'backup_cron_token_hash';

    public function __construct(
        private PDO $db,
        private ExportService $export,
        private Audit $audit,
        private string $backupDir,
    ) {
    }

    /** @return list<array{name: string, size_bytes: int,
     *     created_at: string}> newest first */
    public function listBackups(): array
    {
        $this->ensureDir();
        $out = [];
        foreach (glob($this->backupDir . '/mrs-backup-*.sql')
            ?: [] as $path) {
            $name = basename($path);
            if (preg_match(self::NAME_PATTERN, $name) !== 1) {
                continue;
            }
            $out[] = [
                'name' => $name,
                'size_bytes' => (int) filesize($path),
                'created_at' => date(
                    'Y-m-d H:i:s', (int) filemtime($path)
                ),
                '_mtime' => (int) filemtime($path),
            ];
        }
        usort($out, static fn (array $a, array $b): int =>
            $b['_mtime'] <=> $a['_mtime']);
        foreach ($out as &$row) {
            unset($row['_mtime']);
        }
        return $out;
    }

    public function lastBackupAt(): ?int
    {
        $list = $this->listBackups();
        if ($list === []) {
            return null;
        }
        $ts = strtotime($list[0]['created_at']);
        return $ts === false ? null : $ts;
    }

    public function isDue(?int $now = null): bool
    {
        $last = $this->lastBackupAt();
        return $last === null
            || ($now ?? time()) - $last >= self::INTERVAL_SECONDS;
    }

    /** @return array{last_backup_at: ?string, due: bool,
     *     retention: int, backups: list<array<string, mixed>>} */
    public function status(): array
    {
        $last = $this->lastBackupAt();
        return [
            'last_backup_at' => $last === null
                ? null : date('Y-m-d H:i:s', $last),
            'due' => $this->isDue(),
            'retention' => self::RETENTION,
            'backups' => $this->listBackups(),
        ];
    }

    /**
     * Create a backup now. $reason: manual|weekly|cron.
     * @return array{name: string, size_bytes: int,
     *     created_at: string}
     */
    public function create(
        ?int $actorId,
        string $ip,
        string $reason = 'manual'
    ): array {
        $this->ensureDir();
        $sql = $this->export->decryptedSqlForBackup();
        $name = 'mrs-backup-' . date('Ymd-His') . '.sql';
        $path = $this->backupDir . '/' . $name;
        // Same-second manual + auto runs must not clobber.
        $suffix = 1;
        while (is_file($path)) {
            $name = 'mrs-backup-' . date('Ymd-His')
                . '-' . $suffix . '.sql';
            // Keep the strict name pattern for list/download:
            // fold the suffix into the seconds field instead.
            $name = 'mrs-backup-' . date('Ymd-')
                . sprintf('%06d', (int) date('His') + $suffix)
                . '.sql';
            $path = $this->backupDir . '/' . $name;
            $suffix++;
        }
        $tmp = $path . '.tmp-' . bin2hex(random_bytes(4));
        if (file_put_contents($tmp, $sql, LOCK_EX) === false) {
            throw new DomainException('E_SERVER');
        }
        chmod($tmp, 0600);
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            throw new DomainException('E_SERVER');
        }
        chmod($path, 0600);
        $this->prune();
        $this->audit->log(
            $actorId,
            'settings.backup.' . $reason,
            'database',
            null,
            $ip,
            'ok'
        );
        return [
            'name' => $name,
            'size_bytes' => (int) filesize($path),
            'created_at' => date(
                'Y-m-d H:i:s', (int) filemtime($path)
            ),
        ];
    }

    /**
     * Weekly trigger for dashboard load / cron. Best-effort and
     * lock-guarded so concurrent dashboard loads create at most
     * one backup. Returns the created backup or null.
     * @return array<string, mixed>|null
     */
    public function runIfDue(
        ?int $actorId,
        string $ip,
        string $reason = 'weekly'
    ): ?array {
        if (!$this->isDue()) {
            return null;
        }
        $this->ensureDir();
        $lock = @fopen($this->backupDir . '/.backup.lock', 'c');
        if ($lock === false) {
            return null;
        }
        try {
            if (!flock($lock, LOCK_EX | LOCK_NB)) {
                return null; // another request is backing up
            }
            if (!$this->isDue()) {
                return null; // created while we waited
            }
            return $this->create($actorId, $ip, $reason);
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /** Download one backup: admin + export password required. */
    public function download(
        int $actorId,
        string $adminPassword,
        string $exportPassword,
        string $name,
        string $ip
    ): string {
        $this->export->verifyBoth(
            $actorId, $adminPassword, $exportPassword,
            'settings.backup.download', $ip
        );
        $path = $this->pathFor($name);
        $sql = @file_get_contents($path);
        if ($sql === false) {
            throw new DomainException('E_NOT_FOUND');
        }
        $this->audit->log(
            $actorId, 'settings.backup.download', 'database',
            null, $ip, 'ok'
        );
        return $sql;
    }

    /** Delete one backup: admin + export password required. */
    public function delete(
        int $actorId,
        string $adminPassword,
        string $exportPassword,
        string $name,
        string $ip
    ): void {
        $this->export->verifyBoth(
            $actorId, $adminPassword, $exportPassword,
            'settings.backup.delete', $ip
        );
        $path = $this->pathFor($name);
        if (!@unlink($path)) {
            throw new DomainException('E_NOT_FOUND');
        }
        $this->audit->log(
            $actorId, 'settings.backup.delete', 'database',
            null, $ip, 'ok'
        );
    }

    /**
     * Generate (or rotate) the cron token. Plaintext is returned
     * once for the hPanel cron command; only its SHA-256 hash is
     * stored in app_settings.
     */
    public function generateCronToken(
        int $actorId,
        string $ip
    ): string {
        $token = bin2hex(random_bytes(24));
        $this->ensureSettingsTable();
        $upsert = (string) $this->db->getAttribute(
            PDO::ATTR_DRIVER_NAME) === 'sqlite'
            ? 'INSERT INTO app_settings
               (setting_key, setting_value, updated_at)
               VALUES (:k, :v, :now)
               ON CONFLICT(setting_key) DO UPDATE SET
               setting_value = :v2, updated_at = :now2'
            : 'INSERT INTO app_settings
               (setting_key, setting_value, updated_at)
               VALUES (:k, :v, :now)
               ON DUPLICATE KEY UPDATE
               setting_value = :v2, updated_at = :now2';
        $stmt = $this->db->prepare($upsert);
        $hash = hash('sha256', $token);
        $now = date('Y-m-d H:i:s');
        $stmt->execute([
            ':k' => self::TOKEN_SETTING, ':v' => $hash,
            ':now' => $now, ':v2' => $hash, ':now2' => $now,
        ]);
        $this->audit->log(
            $actorId, 'settings.backup.cron_token', 'database',
            null, $ip, 'ok'
        );
        return $token;
    }

    public function cronTokenSet(): bool
    {
        return $this->storedTokenHash() !== null;
    }

    /** CLI cron gate: if a token was generated, it must match. */
    public function verifyCronToken(?string $token): bool
    {
        $hash = $this->storedTokenHash();
        if ($hash === null) {
            return true; // shell access is already privileged
        }
        return $token !== null && $token !== ''
            && hash_equals($hash, hash('sha256', $token));
    }

    private function storedTokenHash(): ?string
    {
        try {
            $stmt = $this->db->prepare(
                'SELECT setting_value FROM app_settings
                 WHERE setting_key = :k'
            );
            $stmt->execute([':k' => self::TOKEN_SETTING]);
            $row = $stmt->fetch();
        } catch (\Throwable) {
            return null;
        }
        return is_array($row)
            && is_string($row['setting_value'] ?? null)
            && $row['setting_value'] !== ''
            ? $row['setting_value'] : null;
    }

    private function ensureSettingsTable(): void
    {
        $this->db->exec(
            'CREATE TABLE IF NOT EXISTS app_settings (
                setting_key VARCHAR(64) PRIMARY KEY,
                setting_value TEXT NULL,
                updated_at DATETIME NULL
            )'
        );
    }

    private function pathFor(string $name): string
    {
        if (preg_match(self::NAME_PATTERN, $name) !== 1) {
            throw new DomainException('E_VALIDATION');
        }
        $path = $this->backupDir . '/' . $name;
        if (!is_file($path)) {
            throw new DomainException('E_NOT_FOUND');
        }
        return $path;
    }

    private function prune(): void
    {
        $list = $this->listBackups(); // newest first
        foreach (array_slice($list, self::RETENTION) as $old) {
            @unlink($this->backupDir . '/' . $old['name']);
        }
    }

    private function ensureDir(): void
    {
        if (!is_dir($this->backupDir)
            && !mkdir($this->backupDir, 0700, true)
            && !is_dir($this->backupDir)) {
            throw new DomainException('E_SERVER');
        }
        // Belt-and-braces: deny-all inside the folder itself, in
        // case the root rewrite rules are ever lost. Plain
        // backups must never be publicly downloadable.
        $htaccess = $this->backupDir . '/.htaccess';
        if (!is_file($htaccess)) {
            @file_put_contents(
                $htaccess,
                "# MRS: never serve this directory over HTTP.\n"
                . "Require all denied\nDeny from all\n"
            );
            @chmod($htaccess, 0644);
        }
        $index = $this->backupDir . '/index.html';
        if (!is_file($index)) {
            @file_put_contents($index, '');
        }
    }
}
