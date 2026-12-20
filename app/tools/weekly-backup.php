<?php
declare(strict_types=1);

/**
 * Weekly unencrypted database backup (CLI / hPanel cron).
 *
 * The dashboard already triggers this automatically when an
 * admin signs in and the last backup is over 7 days old; cron
 * is optional belt-and-braces for weeks nobody signs in.
 *
 * hPanel > Advanced > Cron Jobs, weekly, command:
 *   php /home/USER/domains/mrs.devxyasir.com/public_html/app/tools/weekly-backup.php --token=TOKEN
 * Generate TOKEN in Settings > Weekly backups > Generate cron
 * token (shown once; only its hash is stored). If no token was
 * generated, the script runs without one (shell access is
 * already privileged). Add --force to back up even if not due.
 *
 * Backups are plain decrypted SQL in backups/ (deny-all
 * .htaccess, 0600), last 8 kept, restorable via
 * Settings > Import database.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

require dirname(__DIR__) . '/src/Bootstrap.php';
Mrs\Bootstrap::register();

$configFactory = require dirname(__DIR__) . '/config/config.php';
$config = $configFactory();
if (!is_array($config)) {
    fwrite(STDERR, "weekly-backup: not configured\n");
    exit(1);
}

$token = null;
$force = false;
foreach (array_slice($argv, 1) as $arg) {
    if (str_starts_with($arg, '--token=')) {
        $token = substr($arg, 8);
    } elseif ($arg === '--force') {
        $force = true;
    }
}

try {
    $kms = Mrs\Crypto\Kms::fromFile($config['master_key_file']);
    $db = Mrs\Domain\Db::connect($config['db']);
    $built = Mrs\Domain\AppFactory::build($config, $db, $kms);
    $backups = $built['services']->backups;
    if ($backups === null) {
        fwrite(STDERR, "weekly-backup: unavailable\n");
        exit(1);
    }
    if (!$backups->verifyCronToken($token)) {
        fwrite(STDERR, "weekly-backup: invalid token\n");
        exit(1);
    }
    $created = $force
        ? $backups->create(null, '127.0.0.1', 'cron')
        : $backups->runIfDue(null, '127.0.0.1', 'cron');
    echo $created === null
        ? "weekly-backup: not due\n"
        : 'weekly-backup: created ' . $created['name'] . "\n";
} catch (Throwable $e) {
    fwrite(STDERR, 'weekly-backup: failed: '
        . $e->getMessage() . "\n");
    exit(1);
}
