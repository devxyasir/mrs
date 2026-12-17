<?php
declare(strict_types=1);

/**
 * WS gateway entry point (SPEC 2). Production: systemd runs this as the
 * unprivileged mrs user. Requires Composer autoload (Workerman) and env
 * config (app/config/config.php) plus MRS_SIGN_KEY_FILE and MRS_ORIGIN.
 * Fails closed if anything is missing.
 */

require dirname(__DIR__) . '/src/Bootstrap.php';
Mrs\Bootstrap::register();
Mrs\Bootstrap::requireExtensions(
    ['openssl', 'pdo_mysql', 'pcntl', 'posix', 'sockets',
     'fileinfo', 'gd', 'intl', 'mbstring']
);

$vendorAutoload = dirname(__DIR__) . '/vendor/autoload.php';
if (!is_file($vendorAutoload)) {
    fwrite(STDERR, "gateway: composer dependencies not installed\n");
    exit(1);
}
require dirname(__DIR__) . '/vendor/autoload.php';

$configFactory = require dirname(__DIR__) . '/config/config.php';
$config = $configFactory();
$signKeyFile = is_array($config) ? ($config['sign_key_file'] ?? null) : null;
if (!is_array($config) || !$signKeyFile || empty($config['origin'])) {
    fwrite(STDERR, "gateway: not configured\n");
    exit(1);
}
$perms = @fileperms($signKeyFile);
$signPem = @file_get_contents($signKeyFile);
if ($perms === false || ($perms & 0o077) !== 0 || $signPem === false) {
    fwrite(STDERR, "gateway: signing key unavailable or too open\n");
    exit(1);
}
$signingKey = openssl_pkey_get_private($signPem);
if ($signingKey === false) {
    fwrite(STDERR, "gateway: signing key invalid\n");
    exit(1);
}

$kms = Mrs\Crypto\Kms::fromFile($config['master_key_file']);
$db = Mrs\Domain\Db::connect($config['db']);
$app = Mrs\Domain\AppFactory::build($config, $db, $kms);
$auth = $app['auth'];
$audit = $app['audit'];
$services = $app['services'];
$dispatcher = $app['dispatcher'];
$files = $services->files;
// All SPEC actions are registered by AppFactory (file.upload.chunk
// is a binary frame handled below).

$fileChunkHandler = static function (
    Mrs\Ws\Context $ctx,
    string $payload
) use ($files): void {
    Mrs\Security\Rbac::assert($ctx->role(), 'file.upload.chunk');
    if (strlen($payload) < 20) {
        throw new RuntimeException('bad chunk');
    }
    $uploadId = bin2hex(substr($payload, 0, 16));
    $index = unpack('N', substr($payload, 16, 4))[1];
    $files->uploadChunk(
        $uploadId,
        (int) $index,
        substr($payload, 20),
        bin2hex($ctx->session['session_hash'])
    );
};

$gateway = new Mrs\Ws\Gateway(
    $db, $auth, $audit, $dispatcher, $signingKey,
    (string) $config['origin'], $services, $fileChunkHandler
);
$gateway->run();
