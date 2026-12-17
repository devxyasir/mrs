<?php
declare(strict_types=1);

/**
 * CLI installer (v1.1) for VPS use; same engine as the web installer.
 * Passwords come from the environment, never argv:
 *   MRS_INSTALL_DB_PASS=... MRS_INSTALL_ADMIN_PASS=... \
 *   php app/tools/install.php --db-name=mrs --db-user=mrs_app \
 *     --admin-username=admin --origin=https://mrs.example.com \
 *     [--db-host=127.0.0.1] [--db-port=3306] [--db-socket=/run/...]
 *     [--no-create-database] [--mode=shared|vps]
 * Sign-in is username + password only.
 */

require dirname(__DIR__) . '/src/Bootstrap.php';
Mrs\Bootstrap::register();

$options = getopt('', [
    'db-host:', 'db-port:', 'db-socket:', 'db-name:', 'db-user:',
    'admin-username:', 'origin:', 'no-create-database', 'mode:',
]);
$dbPass = getenv('MRS_INSTALL_DB_PASS');
$adminPass = getenv('MRS_INSTALL_ADMIN_PASS');
if (!is_array($options) || empty($options['db-name'])
    || empty($options['db-user']) || empty($options['origin'])
    || $adminPass === false || $adminPass === '') {
    fwrite(STDERR, "usage: see header of app/tools/install.php\n");
    exit(1);
}
$installer = new Mrs\Install\Installer();
if ($installer->isInstalled()) {
    fwrite(STDERR, "already installed\n");
    exit(1);
}
foreach ($installer->requirements($options['mode'] ?? 'vps') as $check) {
    echo ($check['ok'] ? 'OK      '
        : (($check['required'] ?? true) ? 'MISSING ' : 'WARNING '))
        . $check['name']
        . ' (' . $check['detail'] . ")\n";
}
try {
    $result = $installer->run([
        'db_host' => $options['db-host'] ?? '127.0.0.1',
        'db_port' => (int) ($options['db-port'] ?? 3306),
        'db_socket' => $options['db-socket'] ?? '',
        'db_name' => $options['db-name'],
        'db_user' => $options['db-user'],
        'db_pass' => $dbPass === false ? '' : $dbPass,
        'create_database' => !isset($options['no-create-database']),
        'admin_username' => $options['admin-username'] ?? 'admin',
        'admin_password' => $adminPass,
        'admin_password_confirm' => $adminPass,
        'origin' => $options['origin'],
        'mode' => $options['mode'] ?? 'vps',
    ]);
} catch (Mrs\Install\InstallException $e) {
    fwrite(STDERR, 'install failed: ' . $e->getMessage() . "\n");
    exit(1);
}
echo "installed. admin: " . $result['username'] . "\n";
echo "sign in with that username and the admin password.\n";
echo "Back up app/config/secrets/master.key offline now.\n";
