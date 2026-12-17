<?php
declare(strict_types=1);

/**
 * Create the first admin account (username + password only).
 * Usage: MRS_ADMIN_PASSWORD=... php app/tools/create-admin.php <username>
 * Refuses if an admin already exists.
 */

require dirname(__DIR__) . '/src/Bootstrap.php';
Mrs\Bootstrap::register();

$username = $argv[1] ?? '';
if (!preg_match('/^[a-z0-9_.-]{3,32}$/', $username)) {
    fwrite(STDERR, "usage: create-admin.php <username>\n");
    exit(1);
}
$configFactory = require dirname(__DIR__) . '/config/config.php';
$config = $configFactory();
if (!is_array($config)) {
    fwrite(STDERR, "not configured\n");
    exit(1);
}
$kms = Mrs\Crypto\Kms::fromFile($config['master_key_file']);
$db = Mrs\Domain\Db::connect($config['db']);
$stmt = $db->prepare(
    'SELECT COUNT(*) AS c FROM users WHERE role = :role'
);
$stmt->execute([':role' => 'admin']);
if ((int) $stmt->fetch()['c'] > 0) {
    fwrite(STDERR, "an admin already exists; use the Users screen\n");
    exit(1);
}
$passwords = new Mrs\Crypto\Password($kms, $config['breached_list']);
$fields = new Mrs\Crypto\FieldCipher($kms);
$audit = new Mrs\Domain\Audit($db, $kms);
$users = new Mrs\Domain\UserService($db, $kms, $passwords, $fields, $audit);
$adminPassword = getenv('MRS_ADMIN_PASSWORD');
if ($adminPassword === false || $adminPassword === '') {
    fwrite(STDERR, "set MRS_ADMIN_PASSWORD (min 12 characters)\n");
    exit(1);
}
$users->createUser(0, $username, $adminPassword, 'admin', '127.0.0.1');
echo "admin created: $username\n";
