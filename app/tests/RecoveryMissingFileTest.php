<?php
declare(strict_types=1);

use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\Kms;
use Mrs\Domain\DomainException;
use Mrs\Install\InstallException;
use Mrs\Install\Installer;

// --- Recovery of an existing database ---
$makeRecoveryDb = static function (string $master): PDO {
    $pdo = new PDO('sqlite::memory:', null, null, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    ]);
    foreach (['sessions', 'ws_tickets', 'enrolment_tokens',
              'auth_throttle', 'labour_name_tokens'] as $t) {
        $pdo->exec("CREATE TABLE $t (id INTEGER PRIMARY KEY)");
    }
    $pdo->exec('CREATE TABLE users (id INTEGER PRIMARY KEY,
        public_id BLOB, username TEXT, pw_hash TEXT,
        totp_secret_enc BLOB, recovery_hashes_enc BLOB,
        role TEXT, status TEXT, key_version INTEGER)');
    $pdo->exec('CREATE TABLE labour (id INTEGER PRIMARY KEY,
        deleted_at TEXT NULL)');
    $pdo->exec('CREATE TABLE payments (id INTEGER PRIMARY KEY,
        deleted_at TEXT NULL)');
    $pdo->exec('CREATE TABLE company (id INTEGER PRIMARY KEY)');
    $pdo->exec('CREATE TABLE files (id INTEGER PRIMARY KEY,
        rel_path TEXT, deleted_at TEXT NULL)');
    $pdo->exec('CREATE TABLE audit_log (id INTEGER PRIMARY KEY)');
    $pdo->exec('CREATE TABLE audit_chain_head (id INTEGER PRIMARY KEY)');
    $publicId = random_bytes(16);
    $fields = new FieldCipher(new Kms([1 => $master], 1));
    $stmt = $pdo->prepare('INSERT INTO users VALUES
        (1, :pid, :u, :pw, :totp, :rec, :role, :status, 1)');
    $stmt->bindValue(':pid', $publicId, PDO::PARAM_LOB);
    $stmt->bindValue(':u', 'oldadmin');
    $stmt->bindValue(':pw', 'old-hash');
    $stmt->bindValue(':totp', $fields->encrypt('',
        FieldCipher::aad('users', 'totp_secret_enc',
            bin2hex($publicId))), PDO::PARAM_LOB);
    $stmt->bindValue(':rec', $fields->encrypt('[]',
        FieldCipher::aad('users', 'recovery_hashes_enc',
            bin2hex($publicId))), PDO::PARAM_LOB);
    $stmt->bindValue(':role', 'admin');
    $stmt->bindValue(':status', 'active');
    $stmt->execute();
    $pdo->exec("INSERT INTO labour VALUES (1, NULL)");
    $pdo->exec("INSERT INTO payments VALUES (1, NULL)");
    $pdo->exec("INSERT INTO files VALUES
        (1, 'labour/gone/missing.bin', NULL)");
    return $pdo;
};
$recoveryInput = [
    'db_host' => '127.0.0.1', 'db_port' => 3306, 'db_socket' => '',
    'db_name' => 'old_mrs', 'db_user' => 'old_user',
    'db_pass' => 'old-pass', 'origin' => 'https://mrs.example.com',
    'mode' => 'shared',
];
$makeRecoveryRoot = static function (?string $master): string {
    $root = sys_get_temp_dir() . '/mrs-recover-' . bin2hex(random_bytes(4));
    mkdir($root . '/app/config/secrets', 0700, true);
    if ($master !== null) {
        file_put_contents(
            $root . '/app/config/secrets/master.key', $master);
        chmod($root . '/app/config/secrets/master.key', 0600);
    }
    return $root;
};

// Correct original key: preserved, only local+lock written.
$master = random_bytes(32);
$rootOk = $makeRecoveryRoot($master);
$dbOk = $makeRecoveryDb($master);
$installerOk = new Installer(['root' => $rootOk,
    'migration_sql' => [], 'env_configured' => false]);
$result = $installerOk->recoverExisting($recoveryInput,
    static fn (array $cfg, bool $withDb): PDO => $dbOk);
check('recovery preserves counts', $result['recovered'] === true
    && $result['counts']['users'] === 1
    && $result['counts']['labour'] === 1
    && $result['missing_documents'] === 1);
check('recovery writes local+lock 0600',
    (fileperms($rootOk . '/app/config/local.php') & 0o077) === 0
    && (fileperms($rootOk . '/app/config/installed.lock') & 0o077) === 0);
check('recovery keeps master key bytes',
    file_get_contents($rootOk . '/app/config/secrets/master.key')
        === $master);
check('recovery creates no sign key in shared mode',
    !is_file($rootOk . '/app/config/secrets/server_sign.key'));
check('recovery creates storage dirs',
    is_dir($rootOk . '/storage') && is_dir($rootOk . '/tmp')
    && is_dir($rootOk . '/quarantine'));
check('recovery keeps old admin',
    $dbOk->query('SELECT username FROM users')->fetchColumn()
        === 'oldadmin'
    && (int) $dbOk->query('SELECT COUNT(*) FROM users')->fetchColumn()
        === 1);
check('recovery warns missing sign key + missing files',
    str_contains(implode(' ', $result['warnings']), 'server_sign.key')
    && str_contains(implode(' ', $result['warnings']), 'Missing file'));

// Missing key stops, writes nothing.
$rootMissing = $makeRecoveryRoot(null);
$dbMissing = $makeRecoveryDb($master);
$installerMissing = new Installer(['root' => $rootMissing,
    'migration_sql' => [], 'env_configured' => false]);
try {
    $installerMissing->recoverExisting($recoveryInput,
        static fn (array $cfg, bool $withDb): PDO => $dbMissing);
    check('missing key stops recovery', false);
} catch (InstallException $e) {
    check('missing key stops recovery',
        str_contains($e->getMessage(), 'original master.key is missing')
        && str_contains($e->getMessage(), 'NEW empty database')
        && str_contains($e->getMessage(), 'No changes were made'));
}
check('missing key writes nothing',
    !is_file($rootMissing . '/app/config/local.php')
    && !is_file($rootMissing . '/app/config/installed.lock')
    && !is_file($rootMissing . '/app/config/secrets/master.key'));

// Wrong key stops, writes nothing, DB untouched.
$rootWrong = $makeRecoveryRoot(random_bytes(32));
$dbWrong = $makeRecoveryDb($master);
$installerWrong = new Installer(['root' => $rootWrong,
    'migration_sql' => [], 'env_configured' => false]);
try {
    $installerWrong->recoverExisting($recoveryInput,
        static fn (array $cfg, bool $withDb): PDO => $dbWrong);
    check('wrong key stops recovery', false);
} catch (InstallException $e) {
    check('wrong key stops recovery',
        str_contains($e->getMessage(), 'cannot decrypt')
        && str_contains($e->getMessage(), 'NEW empty database'));
}
check('wrong key writes nothing',
    !is_file($rootWrong . '/app/config/local.php')
    && (int) $dbWrong->query('SELECT COUNT(*) FROM users')
        ->fetchColumn() === 1);

// Empty database is directed to fresh install.
$rootEmpty = $makeRecoveryRoot($master);
$dbEmpty = new PDO('sqlite::memory:', null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
]);
$installerEmpty = new Installer(['root' => $rootEmpty,
    'migration_sql' => [], 'env_configured' => false]);
try {
    $installerEmpty->recoverExisting($recoveryInput,
        static fn (array $cfg, bool $withDb): PDO => $dbEmpty);
    check('empty db directed to fresh install', false);
} catch (InstallException $e) {
    check('empty db directed to fresh install',
        str_contains($e->getMessage(), 'Fresh install'));
}
check('empty db recovery writes nothing',
    !is_file($rootEmpty . '/app/config/local.php'));

// --- Missing document blob + re-upload into same record ---
$upId = $fileSvc->beginUpload(1, 'manager', 'session-a', 'labour',
    $labour2, 'other', strlen($png), 'visa.png', null, '127.0.0.1',
    'Visa document');
$fileSvc->uploadChunk($upId, 0, $png, 'session-a');
$missingMeta = $fileSvc->endUpload($upId, 'session-a', '127.0.0.1');
$row = $db->prepare('SELECT rel_path FROM files WHERE public_id = :pid');
$row->bindValue(':pid', hex2bin($missingMeta['id']), PDO::PARAM_LOB);
$row->execute();
$relPath = (string) $row->fetchColumn();
unlink($base . '/storage/' . $relPath);
$listed = array_values(array_filter(
    $fileSvc->listFiles('manager', 'labour', $labour2),
    static fn (array $f): bool => $f['id'] === $missingMeta['id']
))[0];
check('missing blob flagged in list',
    $listed['file_missing'] === true
    && $listed['file_available'] === false);
try {
    $fileSvc->prepareDownload(1, 'manager', $missingMeta['id'],
        '127.0.0.1');
    check('missing download clear error', false);
} catch (DomainException $e) {
    check('missing download clear error',
        $e->getMessage() === 'E_FILE_MISSING');
}
checkThrows('viewer cannot re-upload', fn () => $fileSvc->beginUpload(
    1, 'viewer', 'session-a', 'labour', $labour2, 'other',
    strlen($png), 'visa.png', null, '127.0.0.1', 'Visa document',
    $missingMeta['id']
));
$replaceId = $fileSvc->beginUpload(
    1, 'manager', 'session-a', 'labour', $labour2, 'other',
    strlen($png), 'visa-again.png', null, '127.0.0.1',
    'Ignored new title', $missingMeta['id']
);
$fileSvc->uploadChunk($replaceId, 0, $png, 'session-a');
$replaced = $fileSvc->endUpload($replaceId, 'session-a', '127.0.0.1');
check('re-upload keeps same record + title',
    $replaced['id'] === $missingMeta['id']
    && $replaced['title'] === $missingMeta['title']
    && $replaced['file_available'] === true
    && $replaced['replaced'] === true);
$dl = $fileSvc->prepareDownload(1, 'manager', $missingMeta['id'],
    '127.0.0.1');
check('re-uploaded file downloads',
    file_get_contents($dl['temp_path']) === $png);
unlink($dl['temp_path']);
check('re-upload audited', (int) $db->query(
    "SELECT COUNT(*) FROM audit_log WHERE action = 'file.replace'"
)->fetchColumn() >= 1);
