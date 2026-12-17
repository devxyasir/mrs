<?php
declare(strict_types=1);

/**
 * Generate production secrets (SPEC 7, 13, 15):
 *   master.key      32 random bytes (field/index/wrap/audit/pepper root)
 *   server_sign.key P-256 private key PEM (handshake signing)
 * Prints the pinned public key hex for frontend/src/config.js.
 * Refuses to overwrite existing keys. Run once, as root, then back up
 * master.key OFFLINE and separately from data backups.
 * Usage: php app/tools/keygen.php /etc/mrs/secrets
 */

require dirname(__DIR__) . '/src/Bootstrap.php';
Mrs\Bootstrap::register();

$dir = $argv[1] ?? '';
if ($dir === '' || !is_dir($dir)) {
    fwrite(STDERR, "usage: keygen.php <secrets-dir>\n");
    exit(1);
}
$masterPath = $dir . '/master.key';
$signPath = $dir . '/server_sign.key';
if (file_exists($masterPath) || file_exists($signPath)) {
    fwrite(STDERR, "keys already exist; refusing to overwrite\n");
    exit(1);
}
if (file_put_contents($masterPath, random_bytes(32)) === false) {
    fwrite(STDERR, "cannot write master key\n");
    exit(1);
}
chmod($masterPath, 0400);

$pair = Mrs\Ws\EcKey::generate();
$pem = '';
if (!openssl_pkey_export($pair['private'], $pem)) {
    fwrite(STDERR, "cannot export signing key\n");
    exit(1);
}
if (file_put_contents($signPath, $pem) === false) {
    fwrite(STDERR, "cannot write signing key\n");
    exit(1);
}
chmod($signPath, 0400);

echo "master.key and server_sign.key written (0400).\n";
echo "Back up master.key OFFLINE now, separately from data backups.\n";
echo 'PINNED_SERVER_PUB_HEX = ' . bin2hex($pair['public_raw']) . "\n";
