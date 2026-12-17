<?php
declare(strict_types=1);

use Mrs\Domain\AppFactory;
use Mrs\Domain\Db;
use Mrs\Http\AuthController;
use Mrs\Http\BasePath;
use Mrs\Http\HttpApi;
use Mrs\Install\Installer;

// --- Base path (subfolder installs) ---
check('base root', BasePath::detect(['SCRIPT_NAME' => '/index.php']) === '');
check('base mrs', BasePath::detect(
    ['SCRIPT_NAME' => '/mrs/index.php']
) === '/mrs');
check('base nested', BasePath::detect(
    ['SCRIPT_NAME' => '/a/b/index.php']
) === '/a/b');
check('base preset wins', BasePath::detect(
    ['SCRIPT_NAME' => '/index.php', 'MRS_BASE_PATH' => '/mrs']
) === '/mrs');
check('base strip api', BasePath::strip('/mrs/api', '/mrs') === '/api');
check('base strip root of subfolder',
    BasePath::strip('/mrs', '/mrs') === '/');
check('base strip no prefix match',
    BasePath::strip('/mrsx/api', '/mrs') === '/mrsx/api');
check('base traversal rejected', BasePath::normalise('/../etc') === '');

// --- Cookie scoping ---
$subCookie = (new AuthController($auth, '/mrs', true, 'http'))
    ->sessionCookie('tok');
check('subfolder cookie name+path',
    str_starts_with($subCookie, 'mrs_sid=tok; Path=/mrs/')
    && str_contains($subCookie, 'Secure'));
$rootCookie = (new AuthController($auth, '', true, 'ws'))
    ->sessionCookie('tok');
check('root cookie host prefix',
    str_starts_with($rootCookie, '__Host-mrs_sid=tok; Path=/;'));
$httpCookie = (new AuthController($auth, '/mrs', false, 'http'))
    ->sessionCookie('tok');
check('http cookie not secure-flagged',
    !str_contains($httpCookie, 'Secure'));

// --- DB host candidates ---
check('db hosts order', Db::candidateHosts('sql123.hostinger.com')
    === ['sql123.hostinger.com', 'localhost', '127.0.0.1']);
check('db hosts dedupe', Db::candidateHosts('localhost')
    === ['localhost', '127.0.0.1']);

// --- HTTP API transport (shared mode) ---
$sharedConfig = [
    'mode' => 'shared',
    'breached_list' => null,
    'storage_dir' => $base . '/storage',
    'tmp_dir' => $base . '/tmp',
    'quarantine_dir' => $base . '/quarantine',
    'clam_socket' => '/nonexistent/clam.sock',
    'qpdf_socket' => '/nonexistent/qpdf.sock',
];
$makeSession = static function (int $userId) use ($db): array {
    $token = bin2hex(random_bytes(32));
    $csrf = bin2hex(random_bytes(32));
    $now = date('Y-m-d H:i:s');
    $stmt = $db->prepare(
        'INSERT INTO sessions (token_hash, user_id, csrf_hash,
         created_at, last_seen, expires_at, elevated_until, ua_hash)
         VALUES (:th, :uid, :ch, :now_a, :now_b, :exp, NULL, :ua)'
    );
    Db::bindBlob($stmt, ':th', hash('sha256', $token, true));
    $stmt->bindValue(':uid', $userId, PDO::PARAM_INT);
    Db::bindBlob($stmt, ':ch', hash('sha256', $csrf, true));
    $stmt->bindValue(':now_a', $now);
    $stmt->bindValue(':now_b', $now);
    $stmt->bindValue(':exp', date('Y-m-d H:i:s', time() + 3600));
    Db::bindBlob($stmt, ':ua', hash('sha256', 'test', true));
    $stmt->execute();
    return [$token, $csrf];
};
[$adminToken, $adminCsrf] = $makeSession(1);
// Fresh factory per call simulates separate HTTP processes.
$apiCall = static function (
    ?string $token,
    ?string $csrf,
    string $action,
    array $params = []
) use ($sharedConfig, $db, $kms, $auth, $audit, $base): array {
    $app = AppFactory::build($sharedConfig, $db, $kms);
    $api = new HttpApi(
        $auth, $app['dispatcher'], $app['services'], $audit,
        $base . '/tmp', $db
    );
    return $api->handle($token, $csrf, '127.0.0.1', [
        'action' => $action, 'params' => $params,
    ]);
};
[$status] = $apiCall(null, null, 'auth.whoami');
check('api no session 401', $status === 401);
[$status, $body] = $apiCall($adminToken, 'wrong-csrf', 'auth.whoami');
check('api bad csrf 401', $status === 401 && $body['code'] === 'E_AUTH');
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'auth.whoami');
check('api whoami', $status === 200 && $body['data']['role'] === 'admin');
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'labour.list', [
    'page' => 1,
]);
check('api labour list', $status === 200 && $body['data']['total'] >= 1);
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'no.such.action');
check('api unknown action', $status === 404
    && $body['code'] === 'E_NOT_FOUND');

// Viewer session: RBAC denial through HTTP.
$db->exec("INSERT INTO users (public_id, username, pw_hash,
    totp_secret_enc, recovery_hashes_enc, role, status, created_at,
    updated_at) VALUES (randomblob(16), 'viewer1', 'x', x'00', x'00',
    'viewer', 'active', '2026-01-01', '2026-01-01')");
$viewerId = (int) $db->lastInsertId();
[$viewerToken, $viewerCsrf] = $makeSession($viewerId);
[$status, $body] = $apiCall($viewerToken, $viewerCsrf, 'payment.list', [
    'page' => 1,
]);
check('api rbac forbidden', $status === 403
    && $body['code'] === 'E_FORBIDDEN');

// Upload + download chunk roundtrip via HTTP (multi-chunk PDF).
$pdf = "%PDF-1.4\n" . str_repeat("% padding line for chunking\n", 3000)
    . "trailer\n%%EOF\n";
check('pdf fixture multi-chunk', strlen($pdf) > 65536);
[$status, $body] = $apiCall(
    $adminToken, $adminCsrf, 'file.upload.begin', [
        'owner_type' => 'labour', 'owner_id' => $labour2,
        'doc_type' => 'passport', 'size' => strlen($pdf),
        'declared_name' => 'passport.pdf', 'expires_on' => null,
        'title' => 'Passport - shared mode test',
    ]
);
check('api upload begin', $status === 200);
$uploadId = $body['data']['upload_id'];
$chunkIndex = 0;
foreach (str_split($pdf, 65536) as $chunk) {
    [$status] = $apiCall($adminToken, $adminCsrf, 'file.upload.chunk', [
        'upload_id' => $uploadId, 'index' => $chunkIndex,
        'data_b64' => base64_encode($chunk),
    ]);
    check('api upload chunk ' . $chunkIndex, $status === 200);
    $chunkIndex++;
}
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'file.upload.end', [
    'upload_id' => $uploadId,
]);
check('api upload end', $status === 200
    && $body['data']['title'] === 'Passport - shared mode test');
$sharedFileId = $body['data']['id'];
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'file.download', [
    'id' => $sharedFileId,
]);
check('api download metadata', $status === 200
    && $body['data']['chunks'] >= 2
    && isset($body['data']['download_id']));
$downloadId = $body['data']['download_id'];
$downloaded = '';
for ($i = 0; $i < $body['data']['chunks']; $i++) {
    [$cStatus, $cBody] = $apiCall(
        $adminToken, $adminCsrf, 'file.download.chunk', [
            'download_id' => $downloadId, 'index' => $i,
        ]
    );
    check('api download chunk ' . $i, $cStatus === 200);
    $downloaded .= (string) base64_decode($cBody['data']['data_b64']);
}
check('api download roundtrip identical', $downloaded === $pdf);
[$status] = $apiCall($adminToken, $adminCsrf, 'file.download.chunk', [
    'download_id' => $downloadId, 'index' => 0,
]);
check('api download stash deleted after last chunk', $status === 404);
[$status] = $apiCall($viewerToken, $viewerCsrf, 'file.upload.chunk', [
    'upload_id' => $uploadId, 'index' => 0, 'data_b64' => 'AA==',
]);
check('api upload chunk rbac', $status === 403);

// --- Installer: host fallback + shared mode ---
$rootShared = $makeInstallRoot();
$sqliteShared = new PDO('sqlite::memory:', null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);
$installerShared = new Installer([
    'root' => $rootShared, 'migration_sql' => $installSchema,
    'env_configured' => false,
]);
$sharedInput = $installInput;
$sharedInput['db_host'] = 'sql999.invalid';
$sharedInput['mode'] = 'shared';
$sharedInput['base_path'] = '/mrs';
$sharedInput['origin'] = 'https://example.com/mrs';
$sharedResult = $installerShared->run(
    $sharedInput,
    static function (array $cfg, bool $withDb) use ($sqliteShared): PDO {
        if (($cfg['host'] ?? '') === 'sql999.invalid') {
            throw new PDOException('getaddrinfo failed');
        }
        return $sqliteShared;
    }
);
check('installer host fallback to localhost',
    $sharedResult['db_host_used'] === 'localhost');
check('installer shared mode recorded', $sharedResult['mode'] === 'shared'
    && str_contains(
        (string) file_get_contents($rootShared . '/app/config/local.php'),
        "'mode' => 'shared'"
    )
    && str_contains(
        (string) file_get_contents($rootShared . '/app/config/local.php'),
        "'base_path' => '/mrs'"
    ));
check('installer shared warning shown',
    str_contains(implode(' ', $sharedResult['warnings']), 'Shared hosting'));
$reqShared = $installerShared->requirements('shared');
$gdReq = array_values(array_filter(
    $reqShared, static fn (array $c): bool => $c['name'] === 'ext-gd'
))[0];
check('gd warn-not-block in shared mode', $gdReq['required'] === false);
$reqVps = $installerShared->requirements('vps');
$gdVps = array_values(array_filter(
    $reqVps, static fn (array $c): bool => $c['name'] === 'ext-gd'
))[0];
check('gd required in vps mode', $gdVps['required'] === true);

// Installer: CREATE DATABASE denied -> existing DB fallback + warning.
$fakeMysql = new class extends PDO {
    public function __construct()
    {
        parent::__construct('sqlite::memory:', null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
    }

    public function getAttribute(int $attribute): mixed
    {
        return $attribute === PDO::ATTR_DRIVER_NAME
            ? 'mysql' : parent::getAttribute($attribute);
    }

    public function exec(string $statement): int|false
    {
        if (str_starts_with($statement, 'CREATE DATABASE')) {
            throw new PDOException('Access denied');
        }
        return parent::exec($statement);
    }

    public function query(
        string $query,
        ?int $fetchMode = null,
        mixed ...$fetchModeArgs
    ): PDOStatement|false {
        return parent::query(
            str_replace(' FOR UPDATE', '', $query),
            $fetchMode ?? PDO::FETCH_ASSOC
        );
    }

    public function prepare(
        string $query,
        ?array $options = null
    ): PDOStatement|false {
        if (str_contains($query, 'INFORMATION_SCHEMA')) {
            return new class extends PDOStatement {
                public function execute(?array $params = null): bool
                {
                    return true;
                }

                public function fetch(
                    int $mode = PDO::FETCH_DEFAULT,
                    int $cursorOrientation = PDO::FETCH_ORI_NEXT,
                    int $cursorOffset = 0
                ): mixed {
                    return false;
                }
            };
        }
        return parent::prepare(
            str_replace(' FOR UPDATE', '', $query), $options ?? []
        );
    }
};
$rootDenied = $makeInstallRoot();
$installerDenied = new Installer([
    'root' => $rootDenied, 'migration_sql' => $installSchema,
    'env_configured' => false,
]);
$deniedInput = $installInput;
$deniedInput['mode'] = 'shared';
$deniedInput['origin'] = 'https://example.com/mrs';
$deniedResult = $installerDenied->run(
    $deniedInput,
    static fn (array $cfg, bool $withDb): PDO => $fakeMysql
);
check('create-database denied falls back to existing db',
    $deniedResult['database_created'] === false
    && is_file($rootDenied . '/app/config/installed.lock'));
check('create-database denied warning mentions hPanel',
    str_contains(implode(' ', $deniedResult['warnings']), 'hPanel'));

