<?php
declare(strict_types=1);

/**
 * Static policy check (SPEC section 10.3). Fails (exit 1) if any PHP file
 * under app/ or public/ breaks the rules. This checker itself is excluded
 * from the banned-construct scan because it must name the banned constructs;
 * it is still required to declare strict_types.
 */

$root = dirname(__DIR__, 2);
$scanDirs = [$root . '/app', $root . '/public'];
$self = realpath(__FILE__);

$bannedCalls = [
    'eval', 'exec', 'shell_exec', 'system', 'passthru', 'popen',
    'create_function', 'unserialize', 'extract', 'move_uploaded_file',
    'assert', 'dl', 'putenv', 'mail', 'phpinfo', 'show_source',
    'highlight_file',
];
// proc_open is allowed only in the qpdf sidecar process, which runs
// as its own user with fixed argv (SPEC 11.5, OPEN-DECISIONS #8).
// The app processes disable the exec family entirely.
$procRunnerSuffix = '/tools/qpdf-sidecar.php';

$failures = [];
$checked = 0;

$files = [];
foreach ($scanDirs as $dir) {
    if (!is_dir($dir)) {
        continue;
    }
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)
    );
    foreach ($it as $file) {
        if ($file->isFile() && strtolower($file->getExtension()) === 'php') {
            $files[] = $file->getPathname();
        }
    }
}
sort($files);
// The shared-hosting entry shim at the package root is PHP too.
if (is_file($root . '/index.php')) {
    $files[] = $root . '/index.php';
}

// Only public/index.php may exist as PHP under public/ (SPEC 10.1).
foreach ($files as $path) {
    $rel = substr($path, strlen($root) + 1);
    if (str_starts_with($rel, 'public/') && $rel !== 'public/index.php') {
        $failures[] = "$rel: PHP file under public/ other than index.php";
    }
}

foreach ($files as $path) {
    $rel = substr($path, strlen($root) + 1);
    $code = file_get_contents($path);
    if ($code === false) {
        $failures[] = "$rel: unreadable";
        continue;
    }
    $checked++;

    if (!preg_match('/^<\?php\s+declare\(strict_types=1\);/m', $code)) {
        $failures[] = "$rel: missing declare(strict_types=1)";
    }

    if (realpath($path) === $self) {
        continue;
    }

    // Strip string literals and comments so mentions in text do not match,
    // while real calls still do.
    $stripped = preg_replace(
        [
            '/\'(?:\\\\.|[^\'\\\\])*\'/s',
            '/"(?:\\\\.|[^"\\\\])*"/s',
            '#//[^\n]*#',
            '#/\*.*?\*/#s',
        ],
        "''",
        $code
    ) ?? $code;

    foreach ($bannedCalls as $fn) {
        // A method definition/call named e.g. Rbac::assert() is not the
        // banned assert() construct; only bare calls count.
        if (preg_match(
            '/(?<!function )(?<![\w$>:-])' . $fn . '\s*\(/',
            $stripped
        )) {
            $failures[] = "$rel: banned construct $fn()";
        }
    }
    if (!str_ends_with($path, $procRunnerSuffix)
        && preg_match('/(?<![\w$>:-])proc_open\s*\(/', $stripped)) {
        $failures[] = "$rel: proc_open outside tools/qpdf-sidecar.php";
    }
    if (preg_match('/\$_(FILES|REQUEST)\b/', $stripped)) {
        $failures[] = "$rel: banned superglobal";
    }
    if (preg_match('/\$\$[A-Za-z_{]/', $stripped)) {
        $failures[] = "$rel: variable-variable";
    }
    if (str_contains($stripped, '`')) {
        $failures[] = "$rel: backtick operator";
    }
    // SQL built by concatenation/interpolation: a SQL keyword string joined
    // with . or a variable interpolated into a double-quoted SQL string.
    if (preg_match('/\b(SELECT|INSERT|UPDATE|DELETE)\b[^;]*(\.\s*\$|\{\$)/i', $code)
        && !str_contains($rel, 'tools/')) {
        $failures[] = "$rel: possible string-built SQL";
    }
    // PDO native prepares (MySQL) reject reused named placeholders.
    if (preg_match_all("/prepare\\(\\s*'([^']*)'/s", $code, $queries) > 0) {
        foreach ($queries[1] as $query) {
            preg_match_all('/:[a-z_]+/', $query, $params);
            if (count($params[0]) !== count(array_unique($params[0]))) {
                $failures[] = "$rel: reused named SQL placeholder";
            }
        }
    }
    // include/require with a non-constant path. Sole exemption: the
    // PSR-4 autoloader in Bootstrap.php, which validates the class-name
    // path against a strict pattern before requiring (Composer's own
    // autoloader does the same). Never autoload user-supplied strings.
    if ($rel !== 'app/src/Bootstrap.php'
        && preg_match('/\b(include|require)(_once)?\s*\(?\s*\$/', $stripped)) {
        $failures[] = "$rel: include/require with variable path";
    }
}

if ($failures !== []) {
    fwrite(STDERR, "check-php-files: FAIL (" . count($failures) . ")\n");
    foreach ($failures as $failure) {
        fwrite(STDERR, "  - $failure\n");
    }
    exit(1);
}

echo "check-php-files: OK ($checked PHP files)\n";
exit(0);
