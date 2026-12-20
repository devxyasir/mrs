<?php
declare(strict_types=1);

/**
 * Runtime configuration. Two sources, environment wins:
 *  1. app/config/local.php written by the installer (v1.1) - contains
 *     the DB password, so it is chmod 0600 and never committed/shipped.
 *  2. MRS_* environment variables (VPS/systemd deploy, SPEC 5).
 * Returns null when required settings are missing so callers fail
 * closed.
 *
 * @return array<string, mixed>|null
 */
return static function (): ?array {
    $local = [];
    if (is_file(__DIR__ . '/local.php')) {
        $loaded = require __DIR__ . '/local.php';
        if (is_array($loaded)) {
            $local = $loaded;
        }
    }
    $get = static function (string $env, string $key) use ($local): ?string {
        $value = getenv($env);
        if (is_string($value) && $value !== '') {
            return $value;
        }
        $value = $local[$key] ?? null;
        return is_string($value) && $value !== '' ? $value : null;
    };

    $dbname = $get('MRS_DB_NAME', 'db_name');
    $username = $get('MRS_DB_USER', 'db_user');
    $password = $get('MRS_DB_PASS', 'db_pass');
    $masterKey = $get('MRS_MASTER_KEY_FILE', 'master_key_file');
    if ($dbname === null || $username === null || $password === null
        || $masterKey === null) {
        return null;
    }
    $root = dirname(__DIR__, 2);
    return [
        'db' => [
            'socket' => $get('MRS_DB_SOCKET', 'db_socket'),
            'host' => $get('MRS_DB_HOST', 'db_host') ?? '127.0.0.1',
            'port' => (int) ($get('MRS_DB_PORT', 'db_port') ?? 3306),
            'dbname' => $dbname,
            'username' => $username,
            'password' => $password,
        ],
        'master_key_file' => $masterKey,
        'sign_key_file' => $get('MRS_SIGN_KEY_FILE', 'sign_key_file'),
        'breached_list' => $get('MRS_BREACHED_LIST', 'breached_list'),
        'origin' => $get('MRS_ORIGIN', 'origin'),
        'storage_dir' => $get('MRS_STORAGE_DIR', 'storage_dir')
            ?? $root . '/storage',
        'tmp_dir' => $get('MRS_TMP_DIR', 'tmp_dir') ?? $root . '/tmp',
        'quarantine_dir' => $get('MRS_QUARANTINE_DIR', 'quarantine_dir')
            ?? $root . '/quarantine',
        'backup_dir' => $get('MRS_BACKUP_DIR', 'backup_dir')
            ?? $root . '/backups',
        // 'shared' = Hostinger-style shared hosting (HTTP API,
        // built-in upload checks); anything else = VPS SPEC stack.
        'mode' => ($get('MRS_MODE', 'mode') === 'shared')
            ? 'shared' : 'vps',
        'base_path' => $get('MRS_BASE_PATH', 'base_path') ?? '',
        'clam_socket' => $get('MRS_CLAM_SOCKET', 'clam_socket')
            ?? '/run/clamav/clamd.sock',
        'qpdf_socket' => $get('MRS_QPDF_SOCKET', 'qpdf_socket')
            ?? '/run/mrs/qpdf.sock',
    ];
};
