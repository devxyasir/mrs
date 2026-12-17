<?php
declare(strict_types=1);

/**
 * Integrity manifest (SPEC section 10.3.5).
 * Usage: php manifest.php           -> write manifest.sha256
 *        php manifest.php --check   -> verify, exit 1 on any drift
 */

$root = dirname(__DIR__, 2);
$manifestPath = $root . '/manifest.sha256';
$check = in_array('--check', $argv ?? [], true);

$entries = [];
foreach (['app', 'public'] as $dir) {
    $base = $root . '/' . $dir;
    if (!is_dir($base)) {
        continue;
    }
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS)
    );
    foreach ($it as $file) {
        if ($file->isFile() && strtolower($file->getExtension()) === 'php') {
            $rel = substr($file->getPathname(), strlen($root) + 1);
            $entries[$rel] = hash_file('sha256', $file->getPathname());
        }
    }
}
// The shared-hosting entry shim at the package root is PHP too.
if (is_file($root . '/index.php')) {
    $entries['index.php'] = hash_file('sha256', $root . '/index.php');
}
ksort($entries);

if (!$check) {
    $lines = [];
    foreach ($entries as $rel => $hash) {
        $lines[] = $hash . '  ' . $rel;
    }
    file_put_contents($manifestPath, implode("\n", $lines) . "\n");
    echo 'manifest: wrote ' . count($entries) . " entries\n";
    exit(0);
}

if (!is_file($manifestPath)) {
    fwrite(STDERR, "manifest: FAIL (manifest.sha256 missing)\n");
    exit(1);
}
$expected = [];
foreach (file($manifestPath, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
    if (preg_match('/^([0-9a-f]{64})  (.+)$/', $line, $m)) {
        $expected[$m[2]] = $m[1];
    }
}
$drift = [];
foreach ($expected as $rel => $hash) {
    if (!isset($entries[$rel])) {
        $drift[] = "missing: $rel";
    } elseif (!hash_equals($hash, (string) $entries[$rel])) {
        $drift[] = "changed: $rel";
    }
}
foreach ($entries as $rel => $hash) {
    if (!isset($expected[$rel])) {
        $drift[] = "new: $rel";
    }
}
if ($drift !== []) {
    fwrite(STDERR, "manifest: FAIL\n");
    foreach ($drift as $line) {
        fwrite(STDERR, "  - $line\n");
    }
    exit(1);
}
echo 'manifest: OK (' . count($entries) . " entries)\n";
exit(0);
