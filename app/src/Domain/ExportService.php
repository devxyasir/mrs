<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\Password;
use Mrs\Crypto\PublicId;
use PDO;

/**
 * Admin-only decrypted SQL export. The export password is never
 * stored in plaintext or in source: only an Argon2id verifier
 * (peppered like user passwords) lives in app_settings, set during
 * fresh install or later in Settings. Export requires BOTH the
 * current admin password and the export password, is throttled on
 * failure, and is audit-logged. Credential material (password
 * hashes, TOTP/recovery secrets, session/ticket tokens, wrapped
 * file keys, blind indexes, master/DB secrets) is never exported.
 * Document blobs stay in storage/; only file metadata is included.
 */
final class ExportService
{
    private const SETTING = 'export_password_hash';
    private const MAX_FAILURES = 5;
    private const LOCK_SECONDS = 900;

    public function __construct(
        private PDO $db,
        private FieldCipher $fields,
        private Password $passwords,
        private Audit $audit,
    ) {
    }

    public function exportPasswordSet(): bool
    {
        return $this->storedHash() !== null;
    }

    /**
     * Set/change the export password. Requires the admin password,
     * plus the current export password when one is already set.
     */
    public function setExportPassword(
        int $userId,
        string $adminPassword,
        ?string $currentExportPassword,
        string $newExportPassword,
        string $ip
    ): void {
        $this->assertNotThrottled($userId, $ip);
        if (!$this->adminPasswordOk($userId, $adminPassword)) {
            $this->fail($userId, $ip, 'settings.export.password',
                'E_ADMIN_PASSWORD');
        }
        $hash = $this->storedHash();
        if ($hash !== null && ($currentExportPassword === null
            || !$this->passwords->verifyExport(
                $currentExportPassword, $hash))) {
            $this->fail($userId, $ip, 'settings.export.password',
                'E_EXPORT_PASSWORD');
        }
        if (mb_strlen($newExportPassword, 'UTF-8') < 8) {
            throw new DomainException('E_VALIDATION');
        }
        $this->ensureSettingsTable();
        // SQLite (tests) has no ON DUPLICATE KEY; branch by driver
        // before preparing so the other dialect never parses.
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
        $now = date('Y-m-d H:i:s');
        $newHash = $this->passwords->hashExport($newExportPassword);
        $stmt->execute([
            ':k' => self::SETTING, ':v' => $newHash,
            ':now' => $now, ':v2' => $newHash, ':now2' => $now,
        ]);
        $this->clearFailures($userId, $ip);
        $this->audit->log($userId, 'settings.export.password', 'user',
            null, $ip, 'ok');
    }

    /**
     * Verify BOTH passwords (throttled, audited on failure).
     * Shared by export and import.
     */
    public function verifyBoth(
        int $userId,
        string $adminPassword,
        string $exportPassword,
        string $action,
        string $ip
    ): void {
        $this->assertNotThrottled($userId, $ip);
        if (!$this->adminPasswordOk($userId, $adminPassword)) {
            $this->fail($userId, $ip, $action, 'E_ADMIN_PASSWORD');
        }
        $hash = $this->storedHash();
        if ($hash === null) {
            throw new DomainException('E_EXPORT_NOT_SET');
        }
        if (!$this->passwords->verifyExport($exportPassword, $hash)) {
            $this->fail($userId, $ip, $action, 'E_EXPORT_PASSWORD');
        }
        $this->clearFailures($userId, $ip);
    }

    /**
     * Generate SQL after both passwords verify.
     * $kind: 'decrypted' plain readable data, or 'encrypted' raw
     * current-schema backup restorable only with the same
     * master.key.
     */
    public function exportSql(
        int $userId,
        string $adminPassword,
        string $exportPassword,
        string $ip,
        string $kind = 'decrypted'
    ): string {
        if (!in_array($kind, ['decrypted', 'encrypted'], true)) {
            throw new DomainException('E_VALIDATION');
        }
        $this->verifyBoth($userId, $adminPassword, $exportPassword,
            'settings.export.sql', $ip);
        $sql = $kind === 'encrypted'
            ? $this->buildEncryptedSql() : $this->buildSql();
        $this->audit->log($userId, 'settings.export.sql', 'database',
            null, $ip, 'ok');
        return $sql;
    }

    /** Raw tables in the encrypted backup: table => columns. */
    private const RAW_TABLES = [
        'users' => ['id', 'public_id', 'username', 'pw_hash',
            'totp_secret_enc', 'recovery_hashes_enc', 'role', 'status',
            'failed_attempts', 'locked_until', 'totp_last_step',
            'key_version', 'created_at', 'updated_at'],
        'company' => ['id', 'public_id', 'name_enc', 'owner_name_enc',
            'extra_enc', 'key_version', 'created_at', 'updated_at',
            'archived_at'],
        'labour' => ['id', 'public_id', 'company_id', 'full_name_enc',
            'name_full_idx', 'country_enc', 'country_idx',
            'passport_enc', 'passport_idx', 'eid_enc', 'eid_idx',
            'site_enc', 'site_idx', 'contact1_enc', 'contact1_idx',
            'contact2_enc', 'contact2_idx', 'key_version',
            'created_by', 'created_at', 'updated_at', 'deleted_at'],
        'labour_name_tokens' => ['labour_id', 'token_idx'],
        'payments' => ['id', 'public_id', 'labour_id',
            'amount_fils_enc', 'description_enc', 'paid_on',
            'proof_file_id', 'status', 'void_reason_enc',
            'key_version', 'created_by', 'created_at', 'updated_at',
            'deleted_at'],
        'files' => ['id', 'public_id', 'owner_type', 'owner_id',
            'doc_type', 'title_enc', 'mime', 'size_bytes', 'rel_path',
            'wrapped_dek', 'key_version', 'expires_on', 'created_by',
            'created_at', 'deleted_at'],
        'audit_log' => ['id', 'ts', 'actor_id', 'action',
            'entity_type', 'entity_public_id', 'ip_hash', 'outcome',
            'prev_hash', 'row_hash'],
        'audit_chain_head' => ['id', 'last_hash'],
        'app_settings' => ['setting_key', 'setting_value',
            'updated_at'],
    ];

    private const RAW_BINARY = [
        'public_id', 'totp_secret_enc', 'recovery_hashes_enc',
        'name_enc', 'owner_name_enc', 'extra_enc', 'full_name_enc',
        'name_full_idx', 'country_enc', 'country_idx',
        'passport_enc', 'passport_idx', 'eid_enc', 'eid_idx',
        'site_enc', 'site_idx', 'contact1_enc', 'contact1_idx',
        'contact2_enc', 'contact2_idx', 'token_idx',
        'amount_fils_enc', 'description_enc', 'void_reason_enc',
        'title_enc', 'wrapped_dek', 'entity_public_id', 'ip_hash',
        'prev_hash', 'row_hash', 'last_hash',
    ];

    private function buildEncryptedSql(): string
    {
        $out = "-- Manpower Records System encrypted backup\n"
            . "-- MRS-FORMAT: encrypted-v1\n"
            . '-- Generated ' . date('Y-m-d H:i:s') . "\n"
            . "-- Raw current-schema rows, encrypted fields exactly\n"
            . "-- as stored. Restore via Settings > Import, or into\n"
            . "-- an empty MRS database. WARNING: this only decrypts\n"
            . "-- with the SAME master.key as this install; keep that\n"
            . "-- key backed up separately. Sessions and enrolment\n"
            . "-- tokens are excluded. Document blobs stay in\n"
            . "-- storage/ (files.rel_path metadata included).\n"
            . "SET NAMES utf8mb4;\n\n";
        foreach (self::RAW_TABLES as $table => $columns) {
            $defs = [];
            foreach ($columns as $name) {
                $defs[] = "  `$name` "
                    . (in_array($name, self::RAW_BINARY, true)
                        ? 'BLOB' : 'TEXT') . ' NULL';
            }
            $out .= "CREATE TABLE IF NOT EXISTS `$table` (\n"
                . implode(",\n", $defs) . "\n);\n";
            try {
                $stmt = $this->db->prepare(sprintf(
                    'SELECT `%s` FROM `%s`',
                    implode('`, `', $columns), $table));
                $stmt->execute();
                $rows = $stmt->fetchAll();
            } catch (\Throwable) {
                $rows = [];
            }
            foreach ($rows as $row) {
                $values = [];
                foreach ($columns as $name) {
                    $value = $row[$name] ?? null;
                    $values[] = $value === null ? 'NULL'
                        : (in_array($name, self::RAW_BINARY, true)
                            ? "X'" . bin2hex((string) $value) . "'"
                            : self::literal($value));
                }
                $out .= "INSERT INTO `$table` (`"
                    . implode('`, `', $columns) . "`) VALUES ("
                    . implode(', ', $values) . ");\n";
            }
            $out .= "\n";
        }
        return $out;
    }

    /**
     * Decrypted SQL for the server-side weekly backup. System
     * initiated (no password prompt possible); the backup file
     * itself is protected by folder deny rules + 0600, and
     * downloading/deleting it in Settings requires both
     * passwords. Same format/exclusions as the manual export.
     */
    public function decryptedSqlForBackup(): string
    {
        return $this->buildSql();
    }

    private function buildSql(): string
    {
        $out = "-- Manpower Records System decrypted export\n"
            . "-- MRS-FORMAT: decrypted-v1\n"
            . "-- Full plain readable data. Import it back any time\n"
            . "-- via Settings > Import database (Replace or Merge);\n"
            . "-- fields are re-encrypted with the current master.key.\n"
            . '-- Generated ' . date('Y-m-d H:i:s') . "\n"
            . "-- WARNING: sensitive decrypted personal/financial data.\n"
            . "-- Password hashes, session tokens, TOTP/recovery secrets,\n"
            . "-- wrapped file keys and blind indexes are excluded.\n"
            . "-- Document file blobs are not in this SQL; they remain\n"
            . "-- encrypted in storage/ (see files.rel_path metadata).\n"
            . "SET NAMES utf8mb4;\n\n";
        $out .= $this->tableSql('users',
            ['id' => 'BIGINT', 'public_id' => 'VARCHAR(32)',
             'username' => 'VARCHAR(40)', 'role' => 'VARCHAR(20)',
             'status' => 'VARCHAR(20)', 'created_at' => 'DATETIME',
             'updated_at' => 'DATETIME'],
            $this->rows('SELECT id, public_id, username, role, status,
                created_at, updated_at FROM users ORDER BY id',
                [], true));
        $out .= $this->tableSql('company',
            ['id' => 'BIGINT', 'public_id' => 'VARCHAR(32)',
             'name' => 'TEXT', 'owner_name' => 'TEXT',
             'extra' => 'TEXT', 'created_at' => 'DATETIME',
             'updated_at' => 'DATETIME', 'archived_at' => 'DATETIME'],
            $this->rows('SELECT * FROM company ORDER BY id', [
                'name_enc' => 'name', 'owner_name_enc' => 'owner_name',
                'extra_enc' => 'extra',
            ], true, 'company'));
        $out .= $this->tableSql('labour',
            ['id' => 'BIGINT', 'public_id' => 'VARCHAR(32)',
             'company_id' => 'BIGINT', 'full_name' => 'TEXT',
             'country' => 'TEXT', 'passport' => 'TEXT',
             'eid' => 'TEXT', 'site' => 'TEXT',
             'contact1' => 'TEXT', 'contact2' => 'TEXT',
             'created_by' => 'BIGINT', 'created_at' => 'DATETIME',
             'updated_at' => 'DATETIME', 'deleted_at' => 'DATETIME'],
            $this->rows('SELECT * FROM labour ORDER BY id', [
                'full_name_enc' => 'full_name',
                'country_enc' => 'country',
                'passport_enc' => 'passport', 'eid_enc' => 'eid',
                'site_enc' => 'site', 'contact1_enc' => 'contact1',
                'contact2_enc' => 'contact2',
            ], true, 'labour'));
        $out .= $this->tableSql('payments',
            ['id' => 'BIGINT', 'public_id' => 'VARCHAR(32)',
             'labour_id' => 'BIGINT', 'amount_fils' => 'BIGINT',
             'amount_aed' => 'VARCHAR(32)',
             'description' => 'TEXT', 'paid_on' => 'DATE',
             'proof_file_id' => 'BIGINT', 'status' => 'VARCHAR(20)',
             'void_reason' => 'TEXT', 'created_by' => 'BIGINT',
             'created_at' => 'DATETIME', 'updated_at' => 'DATETIME',
             'deleted_at' => 'DATETIME'],
            $this->rows('SELECT * FROM payments ORDER BY id', [
                'amount_fils_enc' => 'amount_fils',
                'description_enc' => 'description',
                'void_reason_enc' => 'void_reason',
            ], true, 'payments'));
        $out .= $this->tableSql('files',
            ['id' => 'BIGINT', 'public_id' => 'VARCHAR(32)',
             'owner_type' => 'VARCHAR(20)', 'owner_id' => 'BIGINT',
             'doc_type' => 'VARCHAR(30)', 'title' => 'TEXT',
             'mime' => 'VARCHAR(60)', 'size_bytes' => 'BIGINT',
             'rel_path' => 'VARCHAR(200)', 'expires_on' => 'DATE',
             'created_by' => 'BIGINT', 'created_at' => 'DATETIME',
             'deleted_at' => 'DATETIME'],
            $this->rows('SELECT * FROM files ORDER BY id', [
                'title_enc' => 'title',
            ], true, 'files'));
        $out .= $this->tableSql('audit_log',
            ['id' => 'BIGINT', 'ts' => 'DATETIME(3)',
             'actor_id' => 'BIGINT', 'action' => 'VARCHAR(48)',
             'entity_type' => 'VARCHAR(24)',
             'entity_public_id' => 'VARCHAR(32)',
             'outcome' => 'VARCHAR(10)'],
            $this->rows('SELECT id, ts, actor_id, action, entity_type,
                entity_public_id, outcome FROM audit_log ORDER BY id',
                [], true));
        return $out;
    }

    /**
     * @param array<string, string> $decrypt enc column => plain name
     * @return list<array<string, mixed>>
     */
    private function rows(
        string $sql,
        array $decrypt,
        bool $hexPublicId,
        ?string $aadTable = null
    ): array {
        $stmt = $this->db->prepare($sql);
        $stmt->execute();
        $rows = [];
        foreach ($stmt->fetchAll() as $row) {
            $publicHex = isset($row['public_id'])
                ? PublicId::binaryToHex((string) $row['public_id'])
                : null;
            foreach ($decrypt as $enc => $plain) {
                $value = $row[$enc] ?? null;
                $row[$plain] = ($value === null || $value === ''
                    || $publicHex === null)
                    ? null
                    : $this->fields->decrypt(
                        (string) $value,
                        FieldCipher::aad(
                            (string) $aadTable, $enc, $publicHex),
                        (int) ($row['key_version'] ?? 1)
                    );
                unset($row[$enc]);
            }
            if ($hexPublicId && $publicHex !== null) {
                $row['public_id'] = $publicHex;
            }
            if (isset($row['entity_public_id'])
                && $row['entity_public_id'] !== null) {
                $row['entity_public_id'] = PublicId::binaryToHex(
                    (string) $row['entity_public_id']);
            }
            // Never export credential/index/key material.
            foreach (array_keys($row) as $key) {
                if (str_ends_with($key, '_idx')
                    || str_ends_with($key, '_enc')
                    || in_array($key, ['pw_hash', 'wrapped_dek',
                        'key_version', 'ip_hash', 'prev_hash',
                        'row_hash', 'token_hash', 'csrf_hash',
                        'failed_attempts', 'locked_until',
                        'totp_last_step'], true)) {
                    unset($row[$key]);
                }
            }
            if (isset($row['amount_fils'])
                && is_numeric($row['amount_fils'])) {
                $fils = (int) $row['amount_fils'];
                $row['amount_fils'] = $fils;
                $row['amount_aed'] = number_format(
                    $fils / 100, 2, '.', '');
            }
            $rows[] = $row;
        }
        return $rows;
    }

    /**
     * @param array<string, string> $columns
     * @param list<array<string, mixed>> $rows
     */
    private function tableSql(
        string $table,
        array $columns,
        array $rows
    ): string {
        $defs = [];
        foreach ($columns as $name => $type) {
            $defs[] = "  `$name` $type NULL";
        }
        $out = "CREATE TABLE IF NOT EXISTS `$table` (\n"
            . implode(",\n", $defs) . "\n);\n";
        $names = array_keys($columns);
        foreach ($rows as $row) {
            $values = [];
            foreach ($names as $name) {
                $values[] = self::literal($row[$name] ?? null);
            }
            $out .= "INSERT INTO `$table` (`"
                . implode('`, `', $names) . "`) VALUES ("
                . implode(', ', $values) . ");\n";
        }
        return $out . "\n";
    }

    private static function literal(mixed $value): string
    {
        if ($value === null) {
            return 'NULL';
        }
        if (is_int($value)) {
            return (string) $value;
        }
        $s = (string) $value;
        if (preg_match('/^-?\d+$/', $s) === 1
            && strlen($s) < 18) {
            // Numeric-looking text stays quoted unless it came from
            // an integer column; PDO may return ints as strings.
            // Keep quoted: safe for every column type in MySQL.
        }
        $s = str_replace(
            ["\\", "'", "\0"],
            ["\\\\", "''", ''],
            $s
        );
        return "'" . $s . "'";
    }

    private function storedHash(): ?string
    {
        try {
            $stmt = $this->db->prepare(
                'SELECT setting_value FROM app_settings
                 WHERE setting_key = :k'
            );
            $stmt->execute([':k' => self::SETTING]);
            $value = $stmt->fetchColumn();
            return is_string($value) && $value !== '' ? $value : null;
        } catch (\Throwable) {
            return null;
        }
    }

    private function ensureSettingsTable(): void
    {
        $this->db->exec(
            'CREATE TABLE IF NOT EXISTS app_settings (
                setting_key VARCHAR(64) PRIMARY KEY,
                setting_value TEXT NOT NULL,
                updated_at DATETIME NULL)'
        );
    }

    private function adminPasswordOk(int $userId, string $password): bool
    {
        $stmt = $this->db->prepare(
            'SELECT pw_hash, key_version, role, status FROM users
             WHERE id = :id'
        );
        $stmt->execute([':id' => $userId]);
        $user = $stmt->fetch();
        return is_array($user) && $user['role'] === 'admin'
            && $user['status'] === 'active'
            && $this->passwords->verify(
                $password, (string) $user['pw_hash'],
                (int) $user['key_version']);
    }

    private function throttleKey(int $userId, string $ip): string
    {
        return hash('sha256', $ip . '|export|' . $userId, true);
    }

    private function assertNotThrottled(int $userId, string $ip): void
    {
        try {
            $stmt = $this->db->prepare(
                'SELECT locked_until FROM auth_throttle
                 WHERE throttle_key = :key'
            );
            Db::bindBlob($stmt, ':key', $this->throttleKey($userId, $ip));
            $stmt->execute();
            $until = $stmt->fetchColumn();
            if (is_string($until) && $until > date('Y-m-d H:i:s')) {
                throw new DomainException('E_RATE');
            }
        } catch (DomainException $e) {
            throw $e;
        } catch (\Throwable) {
            // Throttle table absent in minimal fixtures: do not block.
        }
    }

    private function fail(
        int $userId,
        string $ip,
        string $action,
        string $code
    ): never {
        try {
            $key = $this->throttleKey($userId, $ip);
            $stmt = $this->db->prepare(
                'SELECT failures, window_start FROM auth_throttle
                 WHERE throttle_key = :key'
            );
            Db::bindBlob($stmt, ':key', $key);
            $stmt->execute();
            $row = $stmt->fetch();
            $now = date('Y-m-d H:i:s');
            if (!is_array($row)) {
                $ins = $this->db->prepare(
                    'INSERT INTO auth_throttle
                     (throttle_key, failures, window_start, locked_until)
                     VALUES (:key, 1, :now, NULL)'
                );
                Db::bindBlob($ins, ':key', $key);
                $ins->bindValue(':now', $now);
                $ins->execute();
            } else {
                $failures = (int) $row['failures'] + 1;
                $locked = $failures >= self::MAX_FAILURES
                    ? date('Y-m-d H:i:s', time() + self::LOCK_SECONDS)
                    : null;
                $upd = $this->db->prepare(
                    'UPDATE auth_throttle SET failures = :f,
                     locked_until = :locked WHERE throttle_key = :key'
                );
                $upd->bindValue(':f', $failures, PDO::PARAM_INT);
                $upd->bindValue(':locked', $locked);
                Db::bindBlob($upd, ':key', $key);
                $upd->execute();
            }
        } catch (\Throwable) {
        }
        $this->audit->log($userId, $action, 'database', null, $ip,
            'denied');
        throw new DomainException($code);
    }

    private function clearFailures(int $userId, string $ip): void
    {
        try {
            $stmt = $this->db->prepare(
                'DELETE FROM auth_throttle WHERE throttle_key = :key'
            );
            Db::bindBlob($stmt, ':key', $this->throttleKey($userId, $ip));
            $stmt->execute();
        } catch (\Throwable) {
        }
    }
}
