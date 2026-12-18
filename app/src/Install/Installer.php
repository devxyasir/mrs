<?php
declare(strict_types=1);

namespace Mrs\Install;

use Mrs\Crypto\CryptoException;
use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\Kms;
use Mrs\Crypto\Password;
use Mrs\Crypto\PublicId;
use Mrs\Domain\Audit;
use Mrs\Domain\Db;
use Mrs\Ws\EcKey;
use PDO;
use RuntimeException;

final class InstallException extends RuntimeException
{
}

/**
 * One-time installer (v1.1). Reachable only before installation; the
 * lock file is written LAST and any failure rolls back everything this
 * run created (config, keys, dirs, pinned-key edit, database/tables),
 * so a failed install never strands a half-configured system.
 * No manual config editing: DB settings + admin account come from the
 * form/CLI, the database is created automatically when asked.
 */
final class Installer
{
    private string $root;
    private string $configDir;
    /** @var list<string> migration SQL, injectable for tests */
    private ?array $migrationSql;
    private bool $envConfigured;

    /**
     * @param array{root?: string, config_dir?: string,
     *              migration_sql?: list<string>,
     *              env_configured?: bool} $options
     */
    public function __construct(array $options = [])
    {
        $this->root = $options['root'] ?? dirname(__DIR__, 3);
        $this->configDir = $options['config_dir']
            ?? $this->root . '/app/config';
        $this->migrationSql = $options['migration_sql'] ?? null;
        $this->envConfigured = $options['env_configured']
            ?? (getenv('MRS_DB_NAME') !== false
                && getenv('MRS_DB_NAME') !== '');
    }

    public function lockPath(): string
    {
        return $this->configDir . '/installed.lock';
    }

    public function isInstalled(): bool
    {
        return is_file($this->lockPath())
            || is_file($this->configDir . '/local.php')
            || $this->envConfigured;
    }

    /**
     * Server requirements for the install screen. In shared mode
     * gd/intl are warnings, not blockers: intl has a normalisation
     * fallback, and without GD image uploads are rejected with a
     * clear error instead of being accepted unsanitised.
     * @return list<array{name: string, ok: bool, detail: string,
     *                    required: bool}>
     */
    public function requirements(string $mode = 'shared'): array
    {
        $checks = [];
        $checks[] = [
            'name' => 'PHP 8.3+',
            'ok' => PHP_VERSION_ID >= 80300,
            'detail' => PHP_VERSION,
            'required' => true,
        ];
        foreach (['sodium', 'openssl', 'pdo_mysql', 'fileinfo', 'gd',
                  'intl', 'mbstring'] as $ext) {
            // ext-sodium is optional when ext-openssl exists: field
            // and file encryption then use AES-256-GCM (Aead v2).
            // Hostinger shared hosting has no sodium but has openssl.
            if ($ext === 'sodium' && !extension_loaded('sodium')
                && extension_loaded('openssl')) {
                $checks[] = [
                    'name' => 'ext-sodium',
                    'ok' => true,
                    'detail' => 'not needed - OpenSSL AES-256-GCM '
                        . 'will be used',
                    'required' => false,
                ];
                continue;
            }
            $required = $mode !== 'shared'
                || !in_array($ext, ['gd', 'intl'], true);
            $checks[] = [
                'name' => 'ext-' . $ext,
                'ok' => extension_loaded($ext),
                'detail' => extension_loaded($ext) ? 'loaded'
                    : ($required ? 'missing'
                        : 'missing (warning: '
                            . ($ext === 'gd'
                                ? 'image uploads will be rejected'
                                : 'name search uses fallback folding')
                            . ')'),
                'required' => $required,
            ];
        }
        foreach (['app/config' => $this->configDir,
                  'storage' => $this->root . '/storage',
                  'tmp' => $this->root . '/tmp',
                  'quarantine' => $this->root . '/quarantine',
                  'public/assets/js' => $this->root . '/public/assets/js',
                 ] as $label => $dir) {
            $writable = is_dir($dir) ? is_writable($dir)
                : is_writable(dirname($dir));
            $checks[] = [
                'name' => 'Writable: ' . $label,
                'ok' => $writable,
                'detail' => $writable ? 'yes' : 'no',
                'required' => true,
            ];
        }
        return $checks;
    }

    /**
     * Run the install. Input keys: db_host, db_port, db_socket,
     * db_name, db_user, db_pass, create_database (bool),
     * admin_username, admin_password, admin_password_confirm, origin.
     * $pdoFactory (tests) receives (array $dbConfig, bool $withDb).
     *
     * @param array<string, mixed> $in
     * @return array{username: string, origin: string}
     * @throws InstallException generic, never contains secrets
     */
    public function run(array $in, ?callable $pdoFactory = null): array
    {
        if ($this->isInstalled()) {
            throw new InstallException('already installed');
        }
        $v = $this->validate($in);
        // Only hard-block here on what makes install impossible;
        // the requirements list on the form shows the rest, and
        // failureCategory() names the category if a later step
        // fails. (Tests inject a PDO factory, so pdo_mysql/intl
        // presence is a form-level requirement, not checked here.)
        if (!extension_loaded('sodium')
            && !extension_loaded('openssl')) {
            throw new InstallException(
                'server requirement not met: ext-openssl (missing). '
                . 'Encryption needs ext-openssl or ext-sodium; '
                . 'enable one in hPanel PHP configuration, then '
                . 'try again.'
            );
        }
        $factory = $pdoFactory ?? static fn (array $cfg, bool $withDb): PDO =>
            self::connect($cfg, $withDb);

        $createdFiles = [];
        $createdDirs = [];
        $configBackups = []; // path => original content
        $dbCreated = false;
        $schemaRan = false;
        $serverPdo = null;
        $warnings = [];
        try {
            // 1. Database: try the entered host, then localhost and
            // 127.0.0.1 (shared hosting puts MySQL on its own host).
            // Create the database automatically when asked; if the
            // host denies CREATE DATABASE (normal on shared
            // hosting), fall back to the existing empty database
            // created in hPanel.
            $db = null;
            $lastError = null;
            foreach (Db::candidateHosts($v['db']['host']) as $host) {
                $cfg = $v['db'];
                $cfg['host'] = $host;
                try {
                    $serverPdo = $factory($cfg, false);
                } catch (\Throwable $e) {
                    $lastError = $e;
                    continue;
                }
                if ($v['create_database']
                    && $serverPdo->getAttribute(PDO::ATTR_DRIVER_NAME)
                        === 'mysql') {
                    try {
                        $existed = $this->databaseExists(
                            $serverPdo, $cfg['dbname']
                        );
                        $serverPdo->exec(sprintf(
                            'CREATE DATABASE IF NOT EXISTS ' . chr(96)
                            . '%s' . chr(96)
                            . ' CHARACTER SET utf8mb4'
                            . ' COLLATE utf8mb4_unicode_ci',
                            $cfg['dbname']
                        ));
                        $dbCreated = !$existed;
                    } catch (\PDOException) {
                        $warnings[] = 'The host did not allow creating '
                            . 'the database automatically, so the '
                            . 'existing database was used. On Hostinger '
                            . 'this is normal: the database and user '
                            . 'must be created in hPanel first and the '
                            . 'user assigned to the database.';
                    }
                }
                try {
                    $db = $factory($cfg, true);
                    $v['db'] = $cfg;
                    break;
                } catch (\Throwable $e) {
                    $lastError = $e;
                    $db = null;
                }
            }
            if ($db === null) {
                throw new InstallException(
                    'could not connect to the database. On Hostinger: '
                    . 'create the database and user in hPanel '
                    . '(Databases), assign the user to the database, '
                    . 'and copy the MySQL hostname shown there into '
                    . 'the Database host field. Check the database '
                    . 'name, user and password, then try again.'
                );
            }
            if ($this->tableExists($db, 'users')) {
                $count = $db->prepare('SELECT COUNT(*) AS c FROM users');
                $count->execute();
                if ((int) $count->fetch()['c'] > 0) {
                    throw new InstallException(
                        'database already contains users. Do not '
                        . 'fresh-install over it: use Recover '
                        . 'existing database with the original '
                        . 'master.key, or fresh-install into a NEW '
                        . 'empty database and leave this old '
                        . 'database untouched.'
                    );
                }
                throw new InstallException('database is not empty');
            }

            // 2. Schema.
            foreach ($this->migrationStatements($db) as $sql) {
                $db->exec($sql);
            }
            $schemaRan = true;

            // 3. Keys + directories.
            $secretsDir = $this->configDir . '/secrets';
            $this->ensureDir($secretsDir, $createdDirs);
            foreach (['storage', 'tmp', 'quarantine'] as $dir) {
                $this->ensureDir($this->root . '/' . $dir, $createdDirs);
            }
            $masterPath = $secretsDir . '/master.key';
            $signPath = $secretsDir . '/server_sign.key';
            if (file_exists($masterPath) || file_exists($signPath)) {
                throw new InstallException('key files already exist');
            }
            $master = random_bytes(32);
            $this->writeFile($masterPath, $master, 0600, $createdFiles);
            $pair = EcKey::generate();
            $pem = '';
            if (!openssl_pkey_export($pair['private'], $pem)) {
                throw new InstallException('signing key generation failed');
            }
            $this->writeFile($signPath, $pem, 0600, $createdFiles);

            // 4. First admin, active, username + password only.
            $kms = new Kms([1 => $master], 1);
            $fields = new FieldCipher($kms);
            $passwords = new Password($kms);
            $audit = new Audit($db, $kms);
            $admin = $this->createAdmin(
                $db, $fields, $passwords, $v['admin_username'],
                $v['admin_password']
            );
            $audit->log($admin['id'], 'system.install', 'user',
                $admin['public_id'], '127.0.0.1', 'ok');
            // Decrypted-export password: store only the verifier.
            if ($v['export_password'] !== '') {
                $db->exec(
                    'CREATE TABLE IF NOT EXISTS app_settings (
                        setting_key VARCHAR(64) PRIMARY KEY,
                        setting_value TEXT NOT NULL,
                        updated_at DATETIME NULL)'
                );
                $stmt = $db->prepare(
                    'INSERT INTO app_settings
                     (setting_key, setting_value, updated_at)
                     VALUES (:k, :v, :now)'
                );
                $stmt->execute([
                    ':k' => 'export_password_hash',
                    ':v' => $passwords->hashExport(
                        $v['export_password']),
                    ':now' => date('Y-m-d H:i:s'),
                ]);
            }

            // 5. Config file (0600, outside webroot).
            $local = [
                'db_host' => $v['db']['host'],
                'db_port' => (string) $v['db']['port'],
                'db_socket' => $v['db']['socket'],
                'db_name' => $v['db']['dbname'],
                'db_user' => $v['db']['username'],
                'db_pass' => $v['db']['password'],
                'master_key_file' => $masterPath,
                'sign_key_file' => $signPath,
                'origin' => $v['origin'],
                'mode' => $v['mode'],
                'base_path' => $v['base_path'],
                'storage_dir' => $this->root . '/storage',
                'tmp_dir' => $this->root . '/tmp',
                'quarantine_dir' => $this->root . '/quarantine',
            ];
            $php = "<?php\ndeclare(strict_types=1);\n"
                . "// Written by the MRS installer. Contains the DB\n"
                . "// password: keep 0600, never commit or share.\n"
                . 'return ' . var_export($local, true) . ";\n";
            $this->writeFile(
                $this->configDir . '/local.php', $php, 0600, $createdFiles
            );

            // 6. Pin the server public key into the built frontend.
            // Asset filenames carry a build hash (cache safety); the
            // manifest names the built config module.
            $pinned = bin2hex($pair['public_raw']);
            $builtConfig = '/public/assets/js/config.js';
            $manifestPath = $this->root
                . '/public/assets/asset-manifest.json';
            if (is_file($manifestPath)) {
                $decoded = json_decode(
                    (string) file_get_contents($manifestPath), true
                );
                if (is_array($decoded)
                    && is_string($decoded['config'] ?? null)
                    && preg_match(
                        '#^js/[A-Za-z0-9._-]+$#', $decoded['config']
                    ) === 1) {
                    $builtConfig = '/public/assets/' . $decoded['config'];
                }
            }
            foreach ([$builtConfig,
                      '/frontend/src/config.js'] as $rel) {
                $path = $this->root . $rel;
                if (!is_file($path) || !is_writable($path)) {
                    continue;
                }
                $original = (string) file_get_contents($path);
                $updated = preg_replace(
                    "/PINNED_SERVER_PUB_HEX = '[^']*'/",
                    "PINNED_SERVER_PUB_HEX = '" . $pinned . "'",
                    $original,
                    1
                );
                if (is_string($updated) && $updated !== $original) {
                    $configBackups[$path] = $original;
                    if (file_put_contents($path, $updated) === false) {
                        throw new InstallException(
                            'cannot write frontend config'
                        );
                    }
                }
            }

            // 7. Lock LAST: only now is the system installed.
            $this->writeFile(
                $this->lockPath(),
                'installed ' . date('Y-m-d H:i:s') . "\n",
                0600,
                $createdFiles
            );
            if ($v['mode'] === 'shared') {
                $warnings[] = 'Shared hosting mode: no ClamAV/qpdf '
                    . 'and no app-layer encrypted WebSocket. Uploads '
                    . 'use built-in checks and data travels over '
                    . 'HTTPS only. This is lower security than the '
                    . 'VPS setup in SPEC.md; keep SSL on and the '
                    . 'folder access rules (.htaccess) in place.';
            }
            return [
                'username' => $v['admin_username'],
                'origin' => $v['origin'],
                'mode' => $v['mode'],
                'db_host_used' => $v['db']['host'],
                'database_created' => $dbCreated,
                'warnings' => $warnings,
            ];
        } catch (\Throwable $e) {
            $this->rollback(
                $createdFiles, $createdDirs, $configBackups,
                $serverPdo, $v['db']['dbname'], $dbCreated, $schemaRan
            );
            if ($e instanceof InstallException) {
                throw $e;
            }
            // Safe category only: DB/driver errors may embed
            // credentials or paths, so never echo the raw message.
            throw new InstallException(self::failureCategory($e));
        }
    }

    /**
     * Reconnect this code copy to an EXISTING MRS database after the
     * files were replaced (for example a whole-folder overwrite on
     * shared hosting). This is deliberately not an installer: it
     * verifies the old database and the original master key, then
     * writes only app/config/local.php + installed.lock and creates
     * storage/tmp/quarantine if missing. It never runs schema
     * creation, creates/resets an admin, generates/overwrites a
     * secret, or deletes/truncates/drops a table or file. The normal
     * additive SchemaUpgrade still runs later on app boot.
     *
     * @param array<string, mixed> $in db_*, origin, mode, base_path
     * @return array<string, mixed>
     */
    public function recoverExisting(
        array $in,
        ?callable $pdoFactory = null
    ): array {
        if ($this->isInstalled()) {
            throw new InstallException('already installed');
        }
        $v = $this->validateConnection($in);
        if (!extension_loaded('sodium')
            && !extension_loaded('openssl')) {
            throw new InstallException(
                'server requirement not met: ext-openssl (missing). '
                . 'Encryption needs ext-openssl or ext-sodium; '
                . 'enable one in hPanel PHP configuration, then '
                . 'try again. No changes were made.'
            );
        }

        $secretsDir = $this->configDir . '/secrets';
        $masterPath = $secretsDir . '/master.key';
        $signPath = $secretsDir . '/server_sign.key';
        if (!is_file($masterPath)) {
            throw new InstallException(
                'original master.key is missing from '
                . 'app/config/secrets/master.key. The old database '
                . 'is encrypted with that key, so its data cannot '
                . 'be read without it and no new key can replace '
                . 'it. Restore the original master.key from a '
                . 'backup/trash and try recovery again, or '
                . 'fresh-install into a NEW empty database and '
                . 'leave the old database untouched. No changes '
                . 'were made.'
            );
        }
        if ($v['mode'] !== 'shared' && !is_file($signPath)) {
            throw new InstallException(
                'server_sign.key is missing. Shared-hosting '
                . 'recovery does not need it, but VPS/WebSocket '
                . 'mode does. Restore the original '
                . 'app/config/secrets/server_sign.key or choose '
                . 'shared hosting. No changes were made.'
            );
        }
        // A key restored through File Manager often lands 0644; the
        // runtime refuses group/other-readable keys. Tighten the
        // existing file's permissions without changing its bytes.
        @chmod($masterPath, 0600);
        if (is_file($signPath)) {
            @chmod($signPath, 0600);
        }
        try {
            $kms = Kms::fromFile($masterPath);
        } catch (CryptoException) {
            throw new InstallException(
                'app/config/secrets/master.key is not a valid '
                . 'original MRS master key. Restore the original '
                . '32-byte master.key from a backup/trash; a new '
                . 'key cannot decrypt the old database. Or '
                . 'fresh-install into a NEW empty database and '
                . 'leave the old database untouched. No changes '
                . 'were made.'
            );
        }

        $factory = $pdoFactory ?? static fn (array $cfg, bool $withDb): PDO =>
            self::connect($cfg, $withDb);
        $db = null;
        foreach (Db::candidateHosts($v['db']['host']) as $host) {
            $cfg = $v['db'];
            $cfg['host'] = $host;
            try {
                $db = $factory($cfg, true);
                $v['db'] = $cfg;
                break;
            } catch (\Throwable) {
                $db = null;
            }
        }
        if ($db === null) {
            throw new InstallException(
                'could not connect to the existing database. '
                . 'Check the database name, user, password and '
                . 'MySQL hostname in hPanel, then try recovery '
                . 'again. No changes were made.'
            );
        }

        try {
            $required = [
                'users', 'sessions', 'ws_tickets', 'enrolment_tokens',
                'auth_throttle', 'labour', 'labour_name_tokens',
                'payments', 'company', 'files', 'audit_log',
                'audit_chain_head',
            ];
            $missingTables = [];
            foreach ($required as $table) {
                if (!$this->tableExists($db, $table)) {
                    $missingTables[] = $table;
                }
            }
            if ($missingTables !== []) {
                throw new InstallException(
                    'this database is not a complete existing MRS '
                    . 'database (missing tables: '
                    . implode(', ', $missingTables) . '). If it '
                    . 'is empty/new, use Fresh install instead. '
                    . 'No changes were made.'
                );
            }
            $userCount = $this->countRows($db, 'users');
            if ($userCount < 1) {
                throw new InstallException(
                    'this database has no MRS users, so there is '
                    . 'no existing installation to recover. Use '
                    . 'Fresh install for a new empty database. '
                    . 'No changes were made.'
                );
            }
            $this->verifyMasterKey($db, $kms);
            $counts = [
                'users' => $userCount,
                'labour' => $this->countRows($db, 'labour'),
                'payments' => $this->countRows($db, 'payments'),
                'documents' => $this->countRows($db, 'files'),
            ];
            $missingDocuments = $this->countMissingDocuments($db);
        } catch (InstallException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new InstallException(
                self::failureCategory($e) . ' No changes were made.'
            );
        }

        $warnings = [];
        if ($v['mode'] === 'shared' && !is_file($signPath)) {
            $warnings[] = 'server_sign.key was not found. Shared '
                . 'hosting does not need it, so recovery continued '
                . 'without creating a replacement secret.';
        }
        if ($missingDocuments > 0) {
            $warnings[] = $missingDocuments . ' document record(s) '
                . 'have no stored file. Sign in with the old '
                . 'account and use Re-upload on each Missing file '
                . 'card; the database records stay in place.';
        }

        $createdFiles = [];
        $createdDirs = [];
        try {
            foreach (['storage', 'tmp', 'quarantine'] as $dir) {
                $path = $this->root . '/' . $dir;
                if (!is_dir($path)) {
                    if (!mkdir($path, 0700, true)) {
                        throw new InstallException(
                            'cannot create directory'
                        );
                    }
                    $createdDirs[] = $path;
                }
            }
            $local = [
                'db_host' => $v['db']['host'],
                'db_port' => (string) $v['db']['port'],
                'db_socket' => $v['db']['socket'],
                'db_name' => $v['db']['dbname'],
                'db_user' => $v['db']['username'],
                'db_pass' => $v['db']['password'],
                'master_key_file' => $masterPath,
                // Shared mode safely ignores a missing sign key;
                // config.php treats '' as not configured.
                'sign_key_file' => is_file($signPath) ? $signPath : '',
                'origin' => $v['origin'],
                'mode' => $v['mode'],
                'base_path' => $v['base_path'],
                'storage_dir' => $this->root . '/storage',
                'tmp_dir' => $this->root . '/tmp',
                'quarantine_dir' => $this->root . '/quarantine',
            ];
            $php = "<?php\ndeclare(strict_types=1);\n"
                . "// Written by MRS existing-database recovery. "
                . "Contains the DB\n"
                . "// password: keep 0600, never commit or share.\n"
                . 'return ' . var_export($local, true) . ";\n";
            $this->writeFile(
                $this->configDir . '/local.php', $php, 0600, $createdFiles
            );
            $this->writeFile(
                $this->lockPath(),
                'recovered existing database '
                    . date('Y-m-d H:i:s') . "\n",
                0600,
                $createdFiles
            );
        } catch (\Throwable $e) {
            foreach (array_reverse($createdFiles) as $file) {
                @unlink($file);
            }
            foreach (array_reverse($createdDirs) as $dir) {
                @rmdir($dir);
            }
            if ($e instanceof InstallException) {
                throw $e;
            }
            throw new InstallException(
                'recovery could not write the local config. '
                . 'Check app/config is writable, then try again. '
                . 'The old database was not changed.'
            );
        }

        return [
            'recovered' => true,
            'origin' => $v['origin'],
            'mode' => $v['mode'],
            'db_host_used' => $v['db']['host'],
            'counts' => $counts,
            'missing_documents' => $missingDocuments,
            'warnings' => $warnings,
        ];
    }

    private function countRows(PDO $db, string $table): int
    {
        // Fixed internal queries only.
        $query = match ($table) {
            'users' => 'SELECT COUNT(*) AS c FROM users',
            'labour' => 'SELECT COUNT(*) AS c FROM labour',
            'payments' => 'SELECT COUNT(*) AS c FROM payments',
            'files' => 'SELECT COUNT(*) AS c FROM files',
            default => throw new InstallException('bad table'),
        };
        $stmt = $db->prepare($query);
        $stmt->execute();
        return (int) ($stmt->fetch()['c'] ?? 0);
    }

    private function verifyMasterKey(PDO $db, Kms $kms): void
    {
        $stmt = $db->prepare(
            'SELECT public_id, totp_secret_enc, recovery_hashes_enc, '
            . 'key_version FROM users '
            . "ORDER BY CASE WHEN role = 'admin' THEN 0 ELSE 1 END, "
            . "CASE WHEN status = 'active' THEN 0 ELSE 1 END, id ASC "
            . 'LIMIT 5'
        );
        $stmt->execute();
        $fields = new FieldCipher($kms);
        foreach ($stmt->fetchAll() as $row) {
            if ((int) $row['key_version'] !== $kms->currentVersion()) {
                continue;
            }
            $publicId = PublicId::binaryToHex((string) $row['public_id']);
            foreach (['totp_secret_enc', 'recovery_hashes_enc'] as $col) {
                if (!isset($row[$col]) || (string) $row[$col] === '') {
                    continue;
                }
                try {
                    $fields->decrypt(
                        (string) $row[$col],
                        FieldCipher::aad('users', $col, $publicId),
                        (int) $row['key_version']
                    );
                    return;
                } catch (\Throwable) {
                    // Try the next encrypted field/user.
                }
            }
        }
        throw new InstallException(
            'the master.key on this server cannot decrypt the '
            . 'existing database. Restore the ORIGINAL '
            . 'app/config/secrets/master.key from a backup/trash; '
            . 'without it the old encrypted data cannot be read '
            . 'and a new key will not help. If the original key '
            . 'is gone, fresh-install into a NEW empty database '
            . 'and leave the old database untouched. No changes '
            . 'were made.'
        );
    }

    private function countMissingDocuments(PDO $db): int
    {
        $stmt = $db->prepare(
            'SELECT rel_path FROM files WHERE deleted_at IS NULL'
        );
        $stmt->execute();
        $missing = 0;
        $storage = $this->root . '/storage';
        foreach ($stmt->fetchAll() as $row) {
            $rel = (string) ($row['rel_path'] ?? '');
            if ($rel === '' || str_contains($rel, '..')
                || str_starts_with($rel, '/')
                || !is_file($storage . '/' . $rel)) {
                $missing++;
            }
        }
        return $missing;
    }

    /**
     * Map an internal failure to a safe, diagnosable category for
     * the install screen. No credentials, paths or raw driver text.
     */
    public static function failureCategory(\Throwable $e): string
    {
        if ($e instanceof \PDOException) {
            $code = (string) $e->getCode();
            $info = $e->errorInfo[1] ?? null;
            if ($code === '1045' || $info === 1045) {
                return 'database login failed: the database user or '
                    . 'password was rejected. Copy them again from '
                    . 'hPanel (Databases) and check the user is '
                    . 'assigned to this database.';
            }
            if (in_array($code, ['1044', '1142', '1227'], true)
                || in_array($info, [1044, 1142, 1227], true)) {
                return 'database permission denied: the database '
                    . 'user exists but lacks permission on this '
                    . 'database. In hPanel, assign the user to the '
                    . 'database with all privileges.';
            }
            if ($code === '1049' || $info === 1049) {
                return 'database not found: create the database in '
                    . 'hPanel (Databases) first, then enter its exact '
                    . 'name here.';
            }
            if ($code === '2002' || $info === 2002
                || $code === '2003' || $info === 2003) {
                return 'database connection failed: the MySQL host '
                    . 'could not be reached. Use the MySQL hostname '
                    . 'shown in hPanel (Databases).';
            }
            if (str_starts_with($code, '42')) {
                return 'database schema error: the database may not '
                    . 'be empty or may be from an older install. Use '
                    . 'a new empty database.';
            }
            return 'database error during installation. Check the '
                . 'database name, user, password and MySQL hostname '
                . 'in hPanel, then try again.';
        }
        if ($e instanceof \Error) {
            return 'server PHP error: a required PHP extension or '
                . 'function is missing on this host. Check the '
                . 'server requirements list above.';
        }
        return 'installation failed; check database settings and '
            . 'server requirements, then try again';
    }

    /** @param array<string, mixed> $in @return array<string, mixed> */
    /** @param array<string, mixed> $in @return array<string, mixed> */
    private function validate(array $in): array
    {
        $v = $this->validateConnection($in, 'vps');
        $str = static fn (string $key): string =>
            is_string($in[$key] ?? null) ? trim($in[$key]) : '';
        $username = $str('admin_username');
        if (preg_match('/^[a-z0-9._-]{3,40}$/', $username) !== 1) {
            throw new InstallException(
                'admin username: 3-40 chars, a-z 0-9 . _ -'
            );
        }
        $password = is_string($in['admin_password'] ?? null)
            ? $in['admin_password'] : '';
        $confirm = is_string($in['admin_password_confirm'] ?? null)
            ? $in['admin_password_confirm'] : '';
        if (!hash_equals($password, $confirm)) {
            throw new InstallException('admin passwords do not match');
        }
        if (mb_strlen($password) < Password::MIN_LENGTH) {
            throw new InstallException(
                'admin password must be at least '
                . Password::MIN_LENGTH . ' characters'
            );
        }
        $v['create_database'] =
            ($in['create_database'] ?? false) === true;
        $v['admin_username'] = $username;
        $v['admin_password'] = $password;
        $exportPassword = is_string($in['export_password'] ?? null)
            ? $in['export_password'] : '';
        if ($exportPassword !== ''
            && mb_strlen($exportPassword, 'UTF-8') < 8) {
            throw new InstallException(
                'database export password must be at least '
                . '8 characters');
        }
        $v['export_password'] = $exportPassword;
        return $v;
    }

    /**
     * Database/origin/mode validation shared by fresh install and
     * existing-database recovery. Recovery defaults to shared
     * hosting and never asks for a new admin.
     * @param array<string, mixed> $in @return array<string, mixed>
     */
    private function validateConnection(
        array $in,
        string $defaultMode = 'shared'
    ): array {
        $str = static fn (string $key): string =>
            is_string($in[$key] ?? null) ? trim($in[$key]) : '';
        $dbName = $str('db_name');
        if (preg_match('/^[A-Za-z0-9_]{1,64}$/', $dbName) !== 1) {
            throw new InstallException(
                'database name must be letters, numbers, underscore'
            );
        }
        $dbUser = $str('db_user');
        if ($dbUser === '' || strlen($dbUser) > 64) {
            throw new InstallException('database user is required');
        }
        $dbPass = is_string($in['db_pass'] ?? null) ? $in['db_pass'] : '';
        $host = $str('db_host') ?: '127.0.0.1';
        if (preg_match('/^[A-Za-z0-9._-]{1,255}$/', $host) !== 1) {
            throw new InstallException('invalid database host');
        }
        $port = (int) ($in['db_port'] ?? 3306);
        if ($port < 1 || $port > 65535) {
            throw new InstallException('invalid database port');
        }
        $socket = $str('db_socket');
        if ($socket !== '' && !str_starts_with($socket, '/')) {
            throw new InstallException('invalid database socket path');
        }
        $origin = rtrim($str('origin'), '/');
        $isLocal = preg_match(
            '#^http://(localhost|127\.0\.0\.1)(:[0-9]+)?'
            . '(/[A-Za-z0-9._~/-]*)?$#', $origin
        ) === 1;
        if (!$isLocal
            && preg_match(
                '#^https://[A-Za-z0-9.-]+(:[0-9]+)?'
                . '(/[A-Za-z0-9._~/-]*)?$#', $origin
            ) !== 1) {
            throw new InstallException(
                'site address must look like '
                . 'https://example.com/mrs'
            );
        }
        $modeInput = $str('mode');
        $mode = $modeInput === 'vps' ? 'vps'
            : ($modeInput === 'shared' ? 'shared' : $defaultMode);
        $basePath = $str('base_path');
        if ($basePath !== ''
            && preg_match('#^/[A-Za-z0-9._~/-]+$#', $basePath) !== 1) {
            throw new InstallException('invalid base path');
        }
        return [
            'db' => [
                'host' => $host,
                'port' => $port,
                'socket' => $socket !== '' ? $socket : null,
                'dbname' => $dbName,
                'username' => $dbUser,
                'password' => $dbPass,
            ],
            'origin' => $origin,
            'mode' => $mode,
            'base_path' => rtrim($basePath, '/'),
        ];
    }

    /** @param array<string, mixed> $cfg */
    private static function connect(array $cfg, bool $withDb): PDO
    {
        // run() iterates candidate hosts; connect exactly this one.
        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ];
        if (!empty($cfg['socket'])) {
            $dsn = 'mysql:unix_socket=' . $cfg['socket']
                . ';charset=utf8mb4';
        } else {
            $dsn = 'mysql:host=' . $cfg['host']
                . ';port=' . (int) $cfg['port'] . ';charset=utf8mb4';
        }
        if ($withDb) {
            $dsn .= ';dbname=' . $cfg['dbname'];
        }
        return new PDO($dsn, $cfg['username'], $cfg['password'], $options);
    }

    private function databaseExists(PDO $pdo, string $name): bool
    {
        if ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) !== 'mysql') {
            return false;
        }
        $stmt = $pdo->prepare(
            'SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA
             WHERE SCHEMA_NAME = :name'
        );
        $stmt->execute([':name' => $name]);
        return is_array($stmt->fetch());
    }

    private function tableExists(PDO $pdo, string $table): bool
    {
        if ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql') {
            $stmt = $pdo->prepare(
                'SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES
                 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = :name'
            );
            $stmt->execute([':name' => $table]);
            return is_array($stmt->fetch());
        }
        $stmt = $pdo->prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table'
             AND name = :name"
        );
        $stmt->execute([':name' => $table]);
        return is_array($stmt->fetch());
    }

    /** @return list<string> */
    private function migrationStatements(PDO $db): array
    {
        if ($this->migrationSql !== null) {
            return $this->migrationSql;
        }
        $files = [$this->root . '/app/migrations/001_init.sql'];
        // 002 only when upgrading a pre-v1.1 schema (fresh 001 already
        // contains the v1.1 columns).
        if ($db->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql'
            && $this->tableExists($db, 'labour')) {
            $stmt = $db->prepare(
                'SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS
                 WHERE TABLE_SCHEMA = DATABASE()
                   AND TABLE_NAME = :table AND COLUMN_NAME = :column'
            );
            $stmt->execute([':table' => 'labour', ':column' => 'contact1_enc']);
            if (!is_array($stmt->fetch())) {
                $files[] = $this->root . '/app/migrations/002_v11.sql';
            }
        }
        $statements = [];
        foreach ($files as $file) {
            $sql = @file_get_contents($file);
            if ($sql === false) {
                throw new InstallException('migration file missing');
            }
            $sql = preg_replace('/^--.*$/m', '', $sql) ?? '';
            foreach (explode(';', $sql) as $statement) {
                $statement = trim($statement);
                if ($statement !== '') {
                    $statements[] = $statement;
                }
            }
        }
        return $statements;
    }

    /** @return array{id: int, public_id: string} */
    private function createAdmin(
        PDO $db,
        FieldCipher $fields,
        Password $passwords,
        string $username,
        string $password
    ): array {
        $publicId = PublicId::generateHex();
        $now = date('Y-m-d H:i:s');
        $stmt = $db->prepare(
            'INSERT INTO users
             (public_id, username, pw_hash, totp_secret_enc,
              recovery_hashes_enc, role, status, key_version,
              created_at, updated_at)
             VALUES (:pid, :username, :pw, :totp, :recovery, :role,
                     :status, :kv, :now_a, :now_b)'
        );
        Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($publicId));
        $stmt->bindValue(':username', $username);
        $stmt->bindValue(':pw', $passwords->hash($password));
        // Legacy columns kept for schema compatibility; sign-in is
        // username + password only, so store inert placeholders.
        Db::bindBlob($stmt, ':totp', $fields->encrypt(
            random_bytes(20),
            FieldCipher::aad('users', 'totp_secret_enc', $publicId)
        ));
        Db::bindBlob($stmt, ':recovery', $fields->encrypt(
            '[]',
            FieldCipher::aad('users', 'recovery_hashes_enc', $publicId)
        ));
        $stmt->bindValue(':role', 'admin');
        $stmt->bindValue(':status', 'active');
        $stmt->bindValue(':kv', 1, PDO::PARAM_INT);
        $stmt->bindValue(':now_a', $now);
        $stmt->bindValue(':now_b', $now);
        $stmt->execute();
        return [
            'id' => (int) $db->lastInsertId(),
            'public_id' => $publicId,
        ];
    }

    /** @param list<string> $createdDirs */
    private function ensureDir(string $dir, array &$createdDirs): void
    {
        if (!is_dir($dir)) {
            if (!mkdir($dir, 0700, true)) {
                throw new InstallException('cannot create directory');
            }
            $createdDirs[] = $dir;
        }
        @chmod($dir, 0700);
    }

    /** @param list<string> $createdFiles */
    private function writeFile(
        string $path,
        string $content,
        int $mode,
        array &$createdFiles
    ): void {
        $tmp = $path . '.tmp-' . bin2hex(random_bytes(4));
        if (file_put_contents($tmp, $content, LOCK_EX) === false) {
            throw new InstallException('cannot write file');
        }
        chmod($tmp, $mode);
        if (!rename($tmp, $path)) {
            @unlink($tmp);
            throw new InstallException('cannot write file');
        }
        chmod($path, $mode);
        $createdFiles[] = $path;
    }

    /**
     * Undo everything this run created. Best effort; never throws.
     * @param list<string> $createdFiles
     * @param list<string> $createdDirs
     * @param array<string, string> $configBackups
     */
    private function rollback(
        array $createdFiles,
        array $createdDirs,
        array $configBackups,
        ?PDO $serverPdo,
        string $dbName,
        bool $dbCreated,
        bool $schemaRan
    ): void {
        foreach ($configBackups as $path => $original) {
            @file_put_contents($path, $original);
        }
        foreach (array_reverse($createdFiles) as $file) {
            @unlink($file);
        }
        foreach (array_reverse($createdDirs) as $dir) {
            @rmdir($dir);
        }
        if ($serverPdo !== null
            && $serverPdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql') {
            try {
                if ($dbCreated) {
                    $serverPdo->exec(sprintf(
                        'DROP DATABASE IF EXISTS ' . chr(96) . '%s' . chr(96), $dbName
                    ));
                } elseif ($schemaRan) {
                    // Pre-existing empty database: drop only our tables.
                    $serverPdo->exec(sprintf('USE ' . chr(96) . '%s' . chr(96), $dbName));
                    $serverPdo->exec('SET FOREIGN_KEY_CHECKS = 0');
                    foreach (['audit_log', 'audit_chain_head', 'files',
                              'company', 'payments', 'labour_name_tokens',
                              'labour', 'auth_throttle',
                              'enrolment_tokens', 'ws_tickets',
                              'sessions', 'users'] as $table) {
                        $serverPdo->exec(sprintf(
                            'DROP TABLE IF EXISTS ' . chr(96) . '%s' . chr(96), $table
                        ));
                    }
                    $serverPdo->exec('SET FOREIGN_KEY_CHECKS = 1');
                }
            } catch (\Throwable) {
                // Best effort: file rollback already done above.
            }
        }
    }
}
