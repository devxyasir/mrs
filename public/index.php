<?php
declare(strict_types=1);

/**
 * Front controller (SPEC sections 2 and 10.1; v1.1 installer;
 * shared-hosting subfolder mode).
 * HTTP surface: GET/POST <base>/install (only before installation),
 * POST <base>/auth/login|logout|ws-ticket, and in shared mode
 * POST <base>/api (same dispatcher/handlers as the WS gateway).
 * <base> is '' at domain root or e.g. '/mrs' in public_html/mrs/.
 * Fails closed with generic errors; never leaks internals.
 */

require dirname(__DIR__) . '/app/src/Bootstrap.php';
Mrs\Bootstrap::register();

$method = $_SERVER['REQUEST_METHOD'] ?? '';
$base = Mrs\Http\BasePath::detect($_SERVER);
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$path = Mrs\Http\BasePath::strip(is_string($path) ? $path : '/', $base);
$routes = ['/auth/login', '/auth/logout', '/auth/ws-ticket', '/api'];
$isHttps = (($_SERVER['HTTPS'] ?? '') === 'on')
    || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');

header('Content-Type: application/json');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');

$respond = static function (int $status, array $body, ?string $cookie): void {
    http_response_code($status);
    if ($cookie !== null) {
        header('Set-Cookie: ' . $cookie);
    }
    echo json_encode($body);
};

// Versioned asset filenames (build hash) so browsers/CDNs never mix
// releases: a stale cached stylesheet fails SRI and renders unstyled.
$assetCss = 'app.css';
$assetManifest = __DIR__ . '/assets/asset-manifest.json';
if (is_file($assetManifest)) {
    $decoded = json_decode((string) file_get_contents($assetManifest), true);
    if (is_array($decoded) && is_string($decoded['css'] ?? null)
        && preg_match('/^[A-Za-z0-9._-]+$/', $decoded['css']) === 1) {
        $assetCss = $decoded['css'];
    }
}

// ---- Installer (v1.1): only before installation -------------------
$installer = new Mrs\Install\Installer();
$installed = $installer->isInstalled();

if ($path === '/install') {
    if ($installed) {
        $respond(404, ['ok' => false, 'code' => 'E_NOT_FOUND'], null);
        return;
    }
    header('Content-Type: text/html; charset=utf-8');
    header("Content-Security-Policy: default-src 'none'; "
        . "style-src 'self'; form-action 'self'; base-uri 'none'; "
        . "frame-ancestors 'none'");
    $esc = static fn (string $s): string =>
        htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
    $host = (string) ($_SERVER['HTTP_HOST'] ?? '');
    $defaultOrigin = preg_match('/^[A-Za-z0-9.-]+(:[0-9]+)?$/', $host) === 1
        ? ($isHttps ? 'https://' : 'http://') . $host . $base : '';
    $renderForm = static function (
        ?string $error,
        array $old,
        string $csrf
    ) use ($installer, $esc, $base, $defaultOrigin, $assetCss): void {
        $val = static fn (string $k, string $d = ''): string =>
            $esc(is_string($old[$k] ?? null) ? $old[$k] : $d);
        $mode = ($old['mode'] ?? 'shared') === 'vps' ? 'vps' : 'shared';
        echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            . '<meta name="viewport" content="width=device-width, '
            . 'initial-scale=1"><title>Install Manpower Records System'
            . '</title><link rel="stylesheet" href="' . $esc($base)
            . '/assets/' . $esc($assetCss) . '">'
            . '</head><body><main class="install-wrap"><div class="card install-card">'
            . '<div class="brand"><span class="brand-mark">MRS</span>'
            . '<span><span class="brand-name">Manpower<em>Records</em></span>'
            . '<span class="brand-sub">Labour · Finance · Documents</span>'
            . '</span></div>'
            . '<h1>Install Manpower Records System</h1>'
            . '<p class="muted">One-time setup. Install immediately '
            . 'after uploading: anyone who reaches this page before '
            . 'you can claim the system. After installation this page '
            . 'is permanently disabled.</p>';
        if ($error !== null) {
            echo '<p class="error-text">' . $esc($error) . '</p>';
        }
        echo '<h2>Server requirements</h2><table class="data">';
        foreach ($installer->requirements($mode) as $check) {
            $status = $check['ok'] ? 'OK'
                : (($check['required'] ?? true) ? 'Missing' : 'Warning');
            echo '<tr><td>' . $esc($check['name']) . '</td><td>'
                . $status . ' (' . $esc($check['detail']) . ')</td></tr>';
        }
        echo '</table><form method="post" action="' . $esc($base)
            . '/install">'
            . '<input type="hidden" name="csrf" value="' . $esc($csrf)
            . '"><h2>Hosting type</h2>'
            . '<label class="field"><input type="radio" name="mode" '
            . 'value="shared"' . ($mode === 'shared' ? ' checked' : '')
            . '> Shared hosting (Hostinger, folder like /mrs/) - '
            . 'full system over HTTPS</label>'
            . '<label class="field"><input type="radio" name="mode" '
            . 'value="vps"' . ($mode === 'vps' ? ' checked' : '')
            . '> VPS / own server (encrypted WebSocket gateway)</label>'
            . '<h2>Database</h2>'
            . '<p class="muted">On Hostinger, first create the '
            . 'database and a database user in hPanel (Databases), '
            . 'assign the user to the database, then copy the '
            . 'database name, user, password and MySQL hostname '
            . 'shown there into this form.</p>'
            . '<label class="field">Database host (MySQL hostname '
            . 'from hPanel)<input class="input" name="db_host" value="'
            . $val('db_host', 'srv844.hstgr.io') . '"></label>'
            . '<label class="field">Database port'
            . '<input class="input" name="db_port" type="number" value="'
            . $val('db_port', '3306') . '"></label>'
            . '<label class="field">Database socket (optional, '
            . 'overrides host/port)<input class="input" name="db_socket" '
            . 'value="' . $val('db_socket') . '"></label>'
            . '<label class="field">Database name'
            . '<input class="input" name="db_name" required value="'
            . $val('db_name', 'u550550079_mrs') . '"></label>'
            . '<label class="field">Database user'
            . '<input class="input" name="db_user" required value="'
            . $val('db_user', 'u550550079_mrs') . '"></label>'
            . '<label class="field">Database password'
            . '<input class="input" name="db_pass" type="password" '
            . 'autocomplete="off"></label>'
            . '<label class="field"><input type="checkbox" '
            . 'name="create_database" value="1" checked> Create the '
            . 'database automatically if it does not exist (shared '
            . 'hosting usually blocks this; the existing hPanel '
            . 'database is then used)</label>'
            . '<h2>Administrator account</h2>'
            . '<label class="field">Admin username'
            . '<input class="input" name="admin_username" required '
            . 'autocomplete="username" value="'
            . $val('admin_username', 'admin') . '"></label>'
            . '<label class="field">Admin password (min 12 characters)'
            . '<input class="input" name="admin_password" '
            . 'type="password" required '
            . 'autocomplete="new-password"></label>'
            . '<label class="field">Confirm admin password'
            . '<input class="input" name="admin_password_confirm" '
            . 'type="password" required '
            . 'autocomplete="new-password"></label>'
            . '<h2>Site</h2>'
            . '<label class="field">Site address (exact public URL, '
            . 'including the folder)<input class="input" name="origin" '
            . 'required placeholder="https://example.com/mrs" value="'
            . $val('origin', 'https://mrs.devxyasir.com') . '"></label>'
            . '<button class="btn btn-primary" type="submit">'
            . 'Install now</button></form></div></main></body></html>';
    };
    if ($method === 'GET') {
        $csrf = bin2hex(random_bytes(32));
        header('Set-Cookie: mrs_install_csrf=' . $csrf
            . '; Path=' . $base . '/install; HttpOnly; SameSite=Strict'
            . ($isHttps ? '; Secure' : ''));
        $renderForm(null, [], $csrf);
        return;
    }
    if ($method !== 'POST') {
        $respond(404, ['ok' => false, 'code' => 'E_NOT_FOUND'], null);
        return;
    }
    $cookieCsrf = $_COOKIE['mrs_install_csrf'] ?? '';
    $formCsrf = $_POST['csrf'] ?? '';
    if (!is_string($cookieCsrf) || !is_string($formCsrf)
        || $cookieCsrf === '' || !hash_equals($cookieCsrf, $formCsrf)) {
        http_response_code(403);
        echo '<p>Invalid form token. Reload the install page.</p>';
        return;
    }
    $input = [
        'db_host' => $_POST['db_host'] ?? '',
        'db_port' => (int) ($_POST['db_port'] ?? 3306),
        'db_socket' => $_POST['db_socket'] ?? '',
        'db_name' => $_POST['db_name'] ?? '',
        'db_user' => $_POST['db_user'] ?? '',
        'db_pass' => $_POST['db_pass'] ?? '',
        'create_database' => ($_POST['create_database'] ?? '') === '1',
        'admin_username' => $_POST['admin_username'] ?? '',
        'admin_password' => $_POST['admin_password'] ?? '',
        'admin_password_confirm' => $_POST['admin_password_confirm'] ?? '',
        'origin' => $_POST['origin'] ?? '',
        'mode' => $_POST['mode'] ?? 'shared',
        'base_path' => $base,
    ];
    try {
        $result = $installer->run($input);
    } catch (Mrs\Install\InstallException $e) {
        $old = $input;
        unset($old['db_pass'], $old['admin_password'],
            $old['admin_password_confirm']);
        $old['db_port'] = (string) $old['db_port'];
        http_response_code(422);
        $renderForm($e->getMessage(), $old, $formCsrf);
        return;
    }
    header('Set-Cookie: mrs_install_csrf=; Path=' . $base . '/install; '
        . 'Max-Age=0; HttpOnly; SameSite=Strict');
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        . '<meta name="viewport" content="width=device-width, '
        . 'initial-scale=1"><title>Installation complete</title>'
        . '<link rel="stylesheet" href="' . $esc($base)
        . '/assets/' . $esc($assetCss) . '"></head>'
        . '<body><main class="login-wrap"><div class="login-split">'
        . '<section class="login-side"><p class="brand-mark">MRS</p>'
        . '<h1>Manpower Records</h1>'
        . '<p>Labour, documents and finance in one place.</p></section>'
        . '<section class="login-panel"><h1>Installation complete</h1>'
        . '<p>Admin user <strong>' . $esc($result['username'])
        . '</strong> is ready. Sign in with that username and the '
        . 'password you just set. Nothing else is needed.</p>';
    foreach ($result['warnings'] ?? [] as $warning) {
        echo '<p class="error-text">' . $esc($warning) . '</p>';
    }
    echo '<p class="error-text">Back up '
        . 'app/config/secrets/master.key offline, separately from '
        . 'database backups. Without it the encrypted data cannot be '
        . 'recovered.</p>'
        . '<p><a class="btn btn-primary" href="' . $esc($base)
        . '/">Go to sign in</a></p>'
        . '</section></div></main></body></html>';
    return;
}
if (!$installed && $method === 'GET' && $path === '/') {
    header('Location: ' . $base . '/install', true, 302);
    return;
}

// The SPA shell (built frontend, public/assets/shell.html). Nginx
// serves this directly in production; this keeps the surface identical
// when only PHP is running. No data is in the shell. Asset URLs in
// the shell are relative, so any subfolder works.
if ($method === 'GET' && $path === '/') {
    $shell = __DIR__ . '/assets/shell.html';
    if (is_file($shell)) {
        header('Content-Type: text/html; charset=utf-8');
        readfile($shell);
        return;
    }
    $respond(503, ['ok' => false, 'code' => 'E_SERVER'], null);
    return;
}

if ($method !== 'POST' || !in_array($path, $routes, true)) {
    $respond(404, ['ok' => false, 'code' => 'E_NOT_FOUND'], null);
    return;
}

try {
    $configFactory = require dirname(__DIR__) . '/app/config/config.php';
    $config = $configFactory();
    if (!is_array($config)) {
        throw new RuntimeException('not configured');
    }
    $shared = ($config['mode'] ?? 'vps') === 'shared';
    // ext-sodium is optional: Aead falls back to OpenSSL
    // AES-256-GCM (Hostinger shared hosting has no sodium).
    // Shared mode: gd/intl warn-not-block (image uploads reject
    // clearly without GD; name folding has a fallback). VPS mode
    // keeps the full SPEC extension set, failing closed.
    Mrs\Bootstrap::requireExtensions($shared
        ? ['openssl', 'pdo_mysql', 'fileinfo', 'mbstring']
        : ['openssl', 'pdo_mysql', 'fileinfo', 'gd', 'intl',
           'mbstring']);

    $kms = Mrs\Crypto\Kms::fromFile($config['master_key_file']);
    $db = Mrs\Domain\Db::connect($config['db']);
    $app = Mrs\Domain\AppFactory::build($config, $db, $kms);
    $auth = $app['auth'];
    $controller = new Mrs\Http\AuthController(
        $auth, $base, $isHttps, $shared ? 'http' : 'ws'
    );

    // Real client IP: only trust the Cloudflare header when the request
    // arrives through the local tunnel (nginx on 127.0.0.1).
    $remote = $_SERVER['REMOTE_ADDR'] ?? '';
    $ip = is_string($remote) ? $remote : '';
    if ($remote === '127.0.0.1' && !empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
        $candidate = (string) $_SERVER['HTTP_CF_CONNECTING_IP'];
        if (filter_var($candidate, FILTER_VALIDATE_IP) !== false) {
            $ip = $candidate;
        }
    }
    $userAgent = (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');
    $sessionToken = null;
    foreach (Mrs\Http\AuthController::cookieNames() as $name) {
        if (isset($_COOKIE[$name]) && is_string($_COOKIE[$name])) {
            $sessionToken = $_COOKIE[$name];
            break;
        }
    }
    $csrf = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? null;
    $csrf = is_string($csrf) ? $csrf : null;

    if ($path === '/api') {
        if (!$shared) {
            $respond(404, ['ok' => false, 'code' => 'E_NOT_FOUND'], null);
            return;
        }
        // 64 KiB chunk base64 + JSON overhead fits well inside this.
        $raw = file_get_contents('php://input', false, null, 0, 262144);
        $body = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($body)) {
            $respond(422, ['ok' => false, 'code' => 'E_VALIDATION'], null);
            return;
        }
        $api = new Mrs\Http\HttpApi(
            $auth, $app['dispatcher'], $app['services'], $app['audit'],
            (string) $config['tmp_dir'], $db
        );
        [$status, $out] = $api->handle($sessionToken, $csrf, $ip, $body);
        $respond($status, $out, null);
        return;
    }
    if ($path === '/auth/login') {
        $raw = file_get_contents('php://input', false, null, 0, 16384);
        $body = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($body)) {
            $respond(401, ['ok' => false, 'code' => 'E_AUTH'], null);
            return;
        }
        [$status, $out, $cookie] = $controller->login($body, $ip, $userAgent);
        $respond($status, $out, $cookie);
        return;
    }
    if ($path === '/auth/logout') {
        [$status, $out, $cookie] = $controller->logout($sessionToken, $csrf, $ip);
        $respond($status, $out, $cookie);
        return;
    }
    [$status, $out, $cookie] = $controller->wsTicket($sessionToken, $csrf);
    $respond($status, $out, $cookie);
} catch (Throwable) {
    $respond(503, ['ok' => false, 'code' => 'E_SERVER'], null);
}
