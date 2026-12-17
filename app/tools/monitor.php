<?php
declare(strict_types=1);

/**
 * Integrity monitor (SPEC 14). Run hourly by systemd timer.
 * Checks: audit hash chain, code manifest drift, failed-login burst,
 * disk usage, quarantine contents (ClamAV detections), backup freshness.
 * Prints ALERT lines and exits non-zero on any alert; wire stdout to
 * email/webhook in the systemd unit or cron.
 */

require dirname(__DIR__) . '/src/Bootstrap.php';
Mrs\Bootstrap::register();

$configFactory = require dirname(__DIR__) . '/config/config.php';
$config = $configFactory();
if (!is_array($config)) {
    fwrite(STDERR, "ALERT monitor: not configured\n");
    exit(1);
}
$alerts = [];

try {
    $kms = Mrs\Crypto\Kms::fromFile($config['master_key_file']);
    $db = Mrs\Domain\Db::connect($config['db']);
    $audit = new Mrs\Domain\Audit($db, $kms);
    if (!$audit->verifyChain()) {
        $alerts[] = 'audit chain break';
    }
    $stmt = $db->prepare(
        'SELECT COUNT(*) AS c FROM audit_log
         WHERE action = :action AND outcome = :outcome
           AND ts >= :since'
    );
    $stmt->execute([
        ':action' => 'auth.login',
        ':outcome' => 'denied',
        ':since' => date('Y-m-d H:i:s', time() - 300),
    ]);
    if ((int) $stmt->fetch()['c'] > 10) {
        $alerts[] = 'more than 10 failed logins in 5 minutes';
    }
} catch (Throwable) {
    $alerts[] = 'monitor cannot reach database or keys';
}

$manifestPath = dirname(__DIR__, 2) . '/manifest.sha256';
$manifestOk = is_file($manifestPath);
if ($manifestOk) {
    foreach (file($manifestPath, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        [$hash, $rel] = array_pad(explode('  ', $line, 2), 2, '');
        $file = dirname(__DIR__, 2) . '/' . $rel;
        if (!is_file($file) || hash_file('sha256', $file) !== $hash) {
            $manifestOk = false;
            break;
        }
    }
}
if (!$manifestOk) {
    $alerts[] = 'code manifest drift';
}

$storageDir = (string) ($config['storage_dir'] ?? '/srv/mrs/storage');
$free = @disk_free_space($storageDir);
$total = @disk_total_space($storageDir);
if ($free !== false && $total !== false && $total > 0
    && ($total - $free) / $total > 0.80) {
    $alerts[] = 'disk over 80% full';
}

$quarantine = (string) ($config['quarantine_dir'] ?? '/srv/mrs/quarantine');
$quarantined = glob($quarantine . '/*');
if (is_array($quarantined) && $quarantined !== []) {
    $alerts[] = 'quarantine not empty (possible malware upload): '
        . count($quarantined) . ' file(s)';
}

$backupDir = getenv('MRS_BACKUP_DIR') ?: '/srv/mrs/backups';
$backups = glob($backupDir . '/mrs-*.tar.age');
$newest = 0;
foreach (is_array($backups) ? $backups : [] as $file) {
    $newest = max($newest, (int) filemtime($file));
}
if ($newest === 0 || time() - $newest > 36 * 3600) {
    $alerts[] = 'no fresh backup in 36 hours';
}

if ($alerts !== []) {
    foreach ($alerts as $alert) {
        echo 'ALERT ' . $alert . "\n";
    }
    exit(1);
}
echo "monitor ok\n";
