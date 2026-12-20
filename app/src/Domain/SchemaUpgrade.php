<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\PublicId;
use PDO;
use RuntimeException;

/**
 * Idempotent multi-company schema upgrade, run on boot from
 * AppFactory::build (the shared HTTP API, the front controller and
 * the WS gateway all build the app through it). Detects the old
 * single-company schema (company.public_id / labour.company_id
 * missing, company.owner_enc instead of owner_name_enc) and upgrades
 * it in place, once per process; a current schema is a few
 * introspection queries and no writes. Any failure throws a generic
 * error so callers fail closed (503 / gateway refuses to start)
 * rather than serving against a half-upgraded schema. No data is
 * dropped: existing labour is assigned to company 1 when it exists,
 * company 1 keeps the legacy public_id its ciphertext is bound to,
 * and company documents (files.owner_id = 1) keep pointing at it.
 * The same steps are in app/migrations/003_multi_company.sql for a
 * manual MySQL upgrade.
 */
final class SchemaUpgrade
{
    /** @var array<int, true> spl_object_id(PDO) => upgraded this process */
    private static array $done = [];

    public static function run(PDO $db, bool $force = false): void
    {
        $key = spl_object_id($db);
        if (!$force && isset(self::$done[$key])) {
            return;
        }
        $driver = (string) $db->getAttribute(PDO::ATTR_DRIVER_NAME);
        $locked = false;
        try {
            if ($driver === 'mysql') {
                // Serialise concurrent first requests after a deploy.
                $stmt = $db->prepare(
                    'SELECT GET_LOCK(:name, :timeout) AS got'
                );
                $stmt->bindValue(':name', 'mrs_schema_upgrade');
                $stmt->bindValue(':timeout', 10, PDO::PARAM_INT);
                $stmt->execute();
                $locked = (int) ($stmt->fetch()['got'] ?? 0) === 1;
                if (!$locked) {
                    throw new RuntimeException('schema upgrade locked');
                }
            }
            self::upgrade($db, $driver);
        } catch (\Throwable) {
            throw new RuntimeException('schema upgrade failed');
        } finally {
            if ($locked) {
                try {
                    $release = $db->prepare(
                        'SELECT RELEASE_LOCK(:name) AS released'
                    );
                    $release->execute([':name' => 'mrs_schema_upgrade']);
                    $release->fetch();
                } catch (\Throwable) {
                    // Connection close releases the lock anyway.
                }
            }
        }
        self::$done[$key] = true;
    }

    private static function upgrade(PDO $db, string $driver): void
    {
        // Settings store (export-password verifier). Additive only.
        $db->exec(
            'CREATE TABLE IF NOT EXISTS app_settings (
                setting_key VARCHAR(64) PRIMARY KEY,
                setting_value TEXT NOT NULL,
                updated_at DATETIME NULL)'
        );
        // Live-search prefix tokens (additive; backfilled lazily
        // by LabourService on first smart search / save).
        $db->exec($driver === 'mysql'
            ? 'CREATE TABLE IF NOT EXISTS labour_search_tokens (
                labour_id BIGINT UNSIGNED NOT NULL,
                token_idx BINARY(32) NOT NULL,
                PRIMARY KEY (labour_id, token_idx),
                INDEX idx_search_token (token_idx)) ENGINE=InnoDB'
            : 'CREATE TABLE IF NOT EXISTS labour_search_tokens (
                labour_id INTEGER NOT NULL,
                token_idx BLOB NOT NULL,
                PRIMARY KEY (labour_id, token_idx))');
        if ($driver !== 'mysql') {
            $db->exec(
                'CREATE INDEX IF NOT EXISTS idx_search_token'
                . ' ON labour_search_tokens (token_idx)'
            );
        }
        $companyCols = self::columns($db, $driver, 'company');
        $labourCols = self::columns($db, $driver, 'labour');
        if ($companyCols === [] || $labourCols === []) {
            throw new RuntimeException('schema upgrade: tables missing');
        }

        // owner_enc -> owner_name_enc (naming made consistent with
        // 001_init.sql; old ciphertext still decrypts via the AAD
        // fallback in CompanyService).
        if (isset($companyCols['owner_enc'])
            && isset($companyCols['owner_name_enc'])) {
            throw new RuntimeException('schema upgrade: owner columns');
        }
        if (isset($companyCols['owner_enc'])) {
            $db->exec(
                'ALTER TABLE company RENAME COLUMN owner_enc'
                . ' TO owner_name_enc'
            );
            $companyCols = self::columns($db, $driver, 'company');
        }
        if (!isset($companyCols['owner_name_enc'])) {
            throw new RuntimeException('schema upgrade: owner column');
        }

        // New company columns (nullable first, backfilled below).
        if (!isset($companyCols['public_id'])) {
            $db->exec($driver === 'mysql'
                ? 'ALTER TABLE company ADD COLUMN public_id'
                    . ' BINARY(16) NULL AFTER id'
                : 'ALTER TABLE company ADD COLUMN public_id BLOB NULL');
        }
        if (!isset($companyCols['created_at'])) {
            $db->exec($driver === 'mysql'
                ? 'ALTER TABLE company ADD COLUMN created_at'
                    . ' DATETIME NULL'
                : 'ALTER TABLE company ADD COLUMN created_at TEXT NULL');
        }
        if (!isset($companyCols['archived_at'])) {
            $db->exec($driver === 'mysql'
                ? 'ALTER TABLE company ADD COLUMN archived_at'
                    . ' DATETIME NULL'
                : 'ALTER TABLE company ADD COLUMN archived_at TEXT NULL');
        }

        // Backfill only when something is actually missing, so a
        // current schema boots read-only (shared hosting builds the
        // app on every request). Company 1 gets the legacy fixed
        // public_id its encrypted fields are AAD-bound to; any other
        // pre-existing row gets a random one. Rows that already have
        // a public_id are never touched.
        $pending = $db->prepare(
            'SELECT COUNT(*) AS c FROM company
             WHERE public_id IS NULL OR created_at IS NULL'
        );
        $pending->execute();
        if ((int) $pending->fetch()['c'] > 0) {
            $legacy = $db->prepare(
                'UPDATE company SET public_id = :pid
                 WHERE id = :id AND public_id IS NULL'
            );
            Db::bindBlob(
                $legacy, ':pid',
                PublicId::hexToBinary(CompanyService::LEGACY_PUBLIC_ID)
            );
            $legacy->bindValue(':id', 1, PDO::PARAM_INT);
            $legacy->execute();

            $missing = $db->prepare(
                'SELECT id FROM company WHERE public_id IS NULL'
            );
            $missing->execute();
            $fill = $db->prepare(
                'UPDATE company SET public_id = :pid WHERE id = :id'
            );
            foreach ($missing->fetchAll() as $row) {
                Db::bindBlob($fill, ':pid', random_bytes(16));
                $fill->bindValue(':id', (int) $row['id'], PDO::PARAM_INT);
                $fill->execute();
        }

        $db->exec(
            'UPDATE company SET created_at = updated_at'
            . ' WHERE created_at IS NULL'
        );
        }

        if ($driver === 'mysql') {
            self::upgradeCompanyMysql($db);
        } else {
            // SQLite: id INTEGER PRIMARY KEY already auto-assigns;
            // enforce public_id uniqueness with an index.
            $db->exec(
                'CREATE UNIQUE INDEX IF NOT EXISTS'
                . ' idx_company_public_id ON company (public_id)'
            );
        }

        // Labour -> company assignment.
        if (!isset($labourCols['company_id'])) {
            $db->exec($driver === 'mysql'
                ? 'ALTER TABLE labour ADD COLUMN company_id'
                    . ' BIGINT UNSIGNED NULL'
                : 'ALTER TABLE labour ADD COLUMN company_id INTEGER NULL');
        }
        if ($driver === 'mysql') {
            if (!self::mysqlIndexExists($db, 'labour', 'idx_labour_company')) {
                $db->exec(
                    'ALTER TABLE labour ADD INDEX idx_labour_company'
                    . ' (company_id, deleted_at)'
                );
            }
        } else {
            $db->exec(
                'CREATE INDEX IF NOT EXISTS idx_labour_company'
                . ' ON labour (company_id, deleted_at)'
            );
        }
        // Existing labour belongs to company 1 when it exists; with no
        // company row it stays unassigned (NULL) until edited, which
        // then requires choosing a company. Skipped entirely once
        // nothing is left unassigned.
        $unassigned = $db->prepare(
            'SELECT COUNT(*) AS c FROM labour
             WHERE company_id IS NULL
               AND EXISTS (SELECT 1 FROM company WHERE id = :cid)'
        );
        $unassigned->bindValue(':cid', 1, PDO::PARAM_INT);
        $unassigned->execute();
        if ((int) $unassigned->fetch()['c'] > 0) {
            $assign = $db->prepare(
                'UPDATE labour SET company_id = :cid
                 WHERE company_id IS NULL
                   AND EXISTS (SELECT 1 FROM company WHERE id = :cid_b)'
            );
            $assign->bindValue(':cid', 1, PDO::PARAM_INT);
            $assign->bindValue(':cid_b', 1, PDO::PARAM_INT);
            $assign->execute();
        }
    }

    /** MySQL-only type tightening for the company table. */
    private static function upgradeCompanyMysql(PDO $db): void
    {
        $cols = self::columns($db, 'mysql', 'company');
        $id = $cols['id'] ?? [];
        if (($id['data_type'] ?? '') !== 'bigint'
            || !str_contains((string) ($id['extra'] ?? ''), 'auto_increment')) {
            $db->exec(
                'ALTER TABLE company MODIFY id BIGINT UNSIGNED'
                . ' NOT NULL AUTO_INCREMENT'
            );
        }
        if (($cols['public_id']['is_nullable'] ?? 'YES') === 'YES') {
            $db->exec(
                'ALTER TABLE company MODIFY public_id BINARY(16) NOT NULL'
            );
        }
        if (!self::mysqlIndexExists($db, 'company', 'idx_company_public_id')
            && !self::mysqlUniqueIndexOn($db, 'company', 'public_id')) {
            $db->exec(
                'ALTER TABLE company ADD UNIQUE INDEX'
                . ' idx_company_public_id (public_id)'
            );
        }
        if (($cols['created_at']['is_nullable'] ?? 'YES') === 'YES') {
            $db->exec(
                'ALTER TABLE company MODIFY created_at DATETIME NOT NULL'
            );
        }
    }

    /**
     * Column metadata keyed by name; empty when the table is absent.
     * @return array<string, array{data_type: string,
     *                             is_nullable: string, extra: string}>
     */
    private static function columns(PDO $db, string $driver, string $table): array
    {
        $out = [];
        if ($driver === 'mysql') {
            $stmt = $db->prepare(
                'SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE, EXTRA
                 FROM INFORMATION_SCHEMA.COLUMNS
                 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table'
            );
            $stmt->execute([':table' => $table]);
            foreach ($stmt->fetchAll() as $row) {
                $out[(string) $row['COLUMN_NAME']] = [
                    'data_type' => (string) $row['DATA_TYPE'],
                    'is_nullable' => (string) $row['IS_NULLABLE'],
                    'extra' => (string) $row['EXTRA'],
                ];
            }
            return $out;
        }
        // Fixed literal PRAGMAs per known table (no interpolation).
        $sql = match ($table) {
            'company' => 'PRAGMA table_info(company)',
            'labour' => 'PRAGMA table_info(labour)',
            default => throw new RuntimeException('schema upgrade table'),
        };
        $stmt = $db->prepare($sql);
        $stmt->execute();
        foreach ($stmt->fetchAll() as $row) {
            $out[(string) $row['name']] = [
                'data_type' => strtolower((string) $row['type']),
                'is_nullable' => (int) $row['notnull'] === 1 ? 'NO' : 'YES',
                'extra' => '',
            ];
        }
        return $out;
    }

    private static function mysqlIndexExists(
        PDO $db,
        string $table,
        string $index
    ): bool {
        $stmt = $db->prepare(
            'SELECT INDEX_NAME FROM INFORMATION_SCHEMA.STATISTICS
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table
               AND INDEX_NAME = :index'
        );
        $stmt->execute([':table' => $table, ':index' => $index]);
        return is_array($stmt->fetch());
    }

    private static function mysqlUniqueIndexOn(
        PDO $db,
        string $table,
        string $column
    ): bool {
        $stmt = $db->prepare(
            'SELECT INDEX_NAME FROM INFORMATION_SCHEMA.STATISTICS
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :table
               AND COLUMN_NAME = :column AND NON_UNIQUE = 0'
        );
        $stmt->execute([':table' => $table, ':column' => $column]);
        return is_array($stmt->fetch());
    }
}
