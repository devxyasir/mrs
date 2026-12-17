<?php
declare(strict_types=1);

use Mrs\Crypto\BlindIndex;
use Mrs\Install\Installer;
use Mrs\Install\InstallException;
use Mrs\Security\Rbac;
use Mrs\Validation\Schema;

// --- Contacts (v1.1) ---
$phoneSchema = Schema::make(['contact1' => ['type' => 'phone']]);
check('phone normalised', $phoneSchema->validate(
    ['contact1' => '+971 50-123 4567']
)['contact1'] === '+971501234567');
check('phone 00 prefix normalised', $phoneSchema->validate(
    ['contact1' => '00971 50 123 4567']
)['contact1'] === '+971501234567');
checkThrows('phone too short rejected', fn () => $phoneSchema->validate(
    ['contact1' => '123']
));
checkThrows('phone letters rejected', fn () => $phoneSchema->validate(
    ['contact1' => 'call-me-now']
));
check('blind index phone formats match',
    $blindIndex->indexPhone('+971 50 123 4567')
    === $blindIndex->indexPhone('00971501234567'));
$contactRecord = $labourSvc->get($labour2);
check('contact stored and returned',
    $contactRecord['contact1'] === '+639171234567'
    && $contactRecord['contact2'] === null);
$rawContact = $db->query(
    'SELECT contact1_enc FROM labour WHERE contact1_enc IS NOT NULL LIMIT 1'
)->fetch();
check('contact encrypted at rest',
    !str_contains((string) $rawContact['contact1_enc'], '63917'));
check('search by contact exact',
    count($labourSvc->search('contact', '+63 917 123 4567')) === 1);
check('search by contact partial no match',
    $labourSvc->search('contact', '+63917123456') === []);

// --- Document title required (v1.1) ---
$titleSchema = Schema::make(['title' => ['type' => 'title']]);
check('title trimmed', $titleSchema->validate(
    ['title' => '  Passport - front page ']
)['title'] === 'Passport - front page');
checkThrows('empty title rejected', fn () => $titleSchema->validate(
    ['title' => '   ']
));
checkThrows('upload without title rejected', fn () => $fileSvc->beginUpload(
    1, 'manager', 'session-t', 'labour', $labour2, 'passport',
    100, 'p.png', null, '127.0.0.1', ''
));
$titledUpload = $fileSvc->beginUpload(
    1, 'manager', 'session-t', 'labour', $labour2, 'passport',
    strlen($png), 'scan.png', null, '127.0.0.1',
    'Passport - front page'
);
$fileSvc->uploadChunk($titledUpload, 0, $png, 'session-t');
$titledMeta = $fileSvc->endUpload($titledUpload, 'session-t', '127.0.0.1');
check('document title kept', $titledMeta['title'] === 'Passport - front page');
$listedTitles = array_column(
    $fileSvc->listFiles('manager', 'labour', $labour2), 'title'
);
check('document title listed',
    in_array('Passport - front page', $listedTitles, true));

// --- Payment update/delete/finance (v1.1) ---
$pay3 = $paymentsSvc->create(
    $labour2, 20000, $today, 'Advance', null, 1, '127.0.0.1'
);
check('payment get', $paymentsSvc->get($pay3)['amount_fils'] === 20000);
check('payment update', $paymentsSvc->update(
    $pay3, 25000, $today, 'Advance corrected', 1, '127.0.0.1'
));
$edited = $paymentsSvc->get($pay3);
check('payment edit applied', $edited['amount_fils'] === 25000
    && $edited['description'] === 'Advance corrected'
    && $edited['updated_at'] !== null);
check('finance list totals', (static function () use ($paymentsSvc, $labour2) {
    $finance = $paymentsSvc->financeList(null, 1);
    foreach ($finance['items'] as $item) {
        if ($item['labour_id'] === $labour2) {
            // 50000 bonus + 25000 edited; voided excluded.
            return $item['total_paid_fils'] === 75000
                && $item['payment_count'] === 2
                && $item['last_payment_date'] !== null
                && $item['contact1'] === '+639171234567';
        }
    }
    return false;
})());
check('finance search by name',
    $paymentsSvc->financeList('Rizal', 1)['total'] === 1);
check('finance search no match',
    $paymentsSvc->financeList('Nobody', 1)['total'] === 0);
check('payment delete soft', $paymentsSvc->delete($pay3, 1, '127.0.0.1'));
check('deleted payment hidden', $paymentsSvc->get($pay3) === null);
check('double delete rejected',
    !$paymentsSvc->delete($pay3, 1, '127.0.0.1'));
check('totals exclude deleted',
    $paymentsSvc->totals()['month_total_fils'] === 50000);
check('list excludes deleted',
    $paymentsSvc->list($labour2, 1)['total'] === 2);
check('payment delete admin only + reauth',
    Rbac::allowed('admin', 'payment.delete')
    && !Rbac::allowed('manager', 'payment.delete')
    && Rbac::requiresReauth('payment.delete'));
check('payment update roles',
    Rbac::allowed('accountant', 'payment.update')
    && !Rbac::allowed('viewer', 'payment.update'));

// --- Installer (v1.1) on SQLite via injected factory ---
$makeInstallRoot = static function (): string {
    $root = sys_get_temp_dir() . '/mrs-install-' . bin2hex(random_bytes(4));
    mkdir($root . '/app/config', 0700, true);
    mkdir($root . '/public/assets/js', 0700, true);
    mkdir($root . '/frontend/src', 0700, true);
    $configJs = "export const PINNED_SERVER_PUB_HEX = '';\n"
        . "export const WS_PATH = '/ws';\n";
    file_put_contents($root . '/public/assets/js/config.js', $configJs);
    file_put_contents($root . '/frontend/src/config.js', $configJs);
    return $root;
};
$installSchema = [
    'CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT,'
    . ' public_id BLOB NOT NULL UNIQUE, username TEXT NOT NULL UNIQUE,'
    . ' pw_hash TEXT NOT NULL, totp_secret_enc BLOB NOT NULL,'
    . ' recovery_hashes_enc BLOB NOT NULL, role TEXT NOT NULL,'
    . ' status TEXT NOT NULL, key_version INTEGER NOT NULL,'
    . ' created_at TEXT NOT NULL, updated_at TEXT NOT NULL)',
    'CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT,'
    . ' ts TEXT NOT NULL, actor_id INTEGER NULL, action TEXT NOT NULL,'
    . ' entity_type TEXT NULL, entity_public_id BLOB NULL,'
    . ' ip_hash BLOB NOT NULL, outcome TEXT NOT NULL,'
    . ' prev_hash BLOB NOT NULL, row_hash BLOB NOT NULL)',
    'CREATE TABLE audit_chain_head (id INTEGER PRIMARY KEY,'
    . ' last_hash BLOB NOT NULL)',
];
$installInput = [
    'db_host' => '127.0.0.1', 'db_port' => 3306, 'db_socket' => '',
    'db_name' => 'mrs', 'db_user' => 'mrs_app', 'db_pass' => 'db-secret',
    'create_database' => true,
    'admin_username' => 'admin',
    'admin_password' => 'correct horse battery',
    'admin_password_confirm' => 'correct horse battery',
    'origin' => 'https://mrs.example.com',
];

$root1 = $makeInstallRoot();
$sqlite = new PDO('sqlite::memory:', null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);
$installer = new Installer([
    'root' => $root1, 'migration_sql' => $installSchema,
    'env_configured' => false,
]);
check('not installed initially', !$installer->isInstalled());
check('requirements listed', count($installer->requirements()) >= 10);
$result = $installer->run(
    $installInput,
    static fn (array $cfg, bool $withDb): PDO => $sqlite
);
check('installer returns no totp/recovery (password only)',
    !isset($result['totp_secret_base32'])
    && !isset($result['recovery_codes'])
    && $result['username'] !== '');
check('installer lock written', is_file($root1 . '/app/config/installed.lock'));
check('installer local config written 0600',
    is_file($root1 . '/app/config/local.php')
    && (fileperms($root1 . '/app/config/local.php') & 0o077) === 0);
check('installer keys written 0600',
    (fileperms($root1 . '/app/config/secrets/master.key') & 0o077) === 0
    && strlen((string) file_get_contents(
        $root1 . '/app/config/secrets/master.key')) === 32);
check('installer dirs created',
    is_dir($root1 . '/storage') && is_dir($root1 . '/tmp')
    && is_dir($root1 . '/quarantine'));
$pinnedJs = (string) file_get_contents($root1 . '/public/assets/js/config.js');
check('pinned key injected',
    preg_match("/PINNED_SERVER_PUB_HEX = '[0-9a-f]{130}'/", $pinnedJs) === 1);
$adminRow = $sqlite->query('SELECT * FROM users')->fetch();
check('admin active with hashed password',
    $adminRow['username'] === 'admin' && $adminRow['status'] === 'active'
    && $adminRow['role'] === 'admin'
    && !str_contains((string) $adminRow['pw_hash'], 'correct horse'));
check('installed after run', $installer->isInstalled());
checkThrows('second install refused', fn () => $installer->run(
    $installInput,
    static fn (array $cfg, bool $withDb): PDO => $sqlite
));

// Rollback: failure mid-run leaves no lock/config/keys, config.js restored.
$root2 = $makeInstallRoot();
$sqlite2 = new PDO('sqlite::memory:', null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);
$badSchema = array_merge($installSchema, ['CREATE TABLE broken (']);
$installer2 = new Installer([
    'root' => $root2, 'migration_sql' => $badSchema,
    'env_configured' => false,
]);
try {
    $installer2->run(
        $installInput,
        static fn (array $cfg, bool $withDb): PDO => $sqlite2
    );
    check('failed install throws', false);
} catch (InstallException $e) {
    check('failed install throws generic',
        !str_contains($e->getMessage(), 'db-secret'));
}
check('rollback: no lock', !is_file($root2 . '/app/config/installed.lock'));
check('rollback: no local config',
    !is_file($root2 . '/app/config/local.php'));
check('rollback: no keys',
    !is_file($root2 . '/app/config/secrets/master.key'));
check('rollback: not installed', !$installer2->isInstalled());
check('rollback: config.js untouched',
    str_contains(
        (string) file_get_contents($root2 . '/public/assets/js/config.js'),
        "PINNED_SERVER_PUB_HEX = ''"
    ));

// Validation failures happen before anything is written.
$root3 = $makeInstallRoot();
$installer3 = new Installer([
    'root' => $root3, 'migration_sql' => $installSchema,
    'env_configured' => false,
]);
$badInput = $installInput;
$badInput['db_name'] = 'mrs; DROP TABLE users';
checkThrows('installer rejects bad db name', fn () => $installer3->run(
    $badInput, static fn (array $cfg, bool $withDb): PDO => $sqlite2
));
$badInput = $installInput;
$badInput['admin_password_confirm'] = 'different password';
checkThrows('installer rejects password mismatch',
    fn () => $installer3->run(
        $badInput, static fn (array $cfg, bool $withDb): PDO => $sqlite2
    ));
check('validation failure writes nothing',
    !is_file($root3 . '/app/config/installed.lock')
    && !is_file($root3 . '/app/config/local.php'));

// --- Dashboard extras + per-labour total (v1.1) ---
check('labour total fils', $paymentsSvc->labourTotalFils($labour2) === 50000);
$extras = $paymentsSvc->dashboardExtras();
check('dashboard grand total', $extras['grand_total_fils'] === 50000);
check('dashboard top labour', $extras['top_labour'] !== []
    && $extras['top_labour'][0]['labour_id'] === $labour2
    && $extras['top_labour'][0]['total_paid_fils'] === 50000);
check('dashboard by site', $extras['payments_by_site'] !== []
    && $extras['payments_by_site'][0]['total_fils'] === 50000);
check('dashboard by country', $extras['payments_by_country'] !== []
    && $extras['payments_by_country'][0]['label'] === 'PH');
check('dashboard recent payments', $extras['recent_payments'] !== []
    && $extras['recent_payments'][0]['labour_name'] === 'José Rizal');
check('dashboard month comparison',
    $extras['this_month_fils'] === 50000
    && $extras['last_month_fils'] === 0
    && $extras['month_delta_percent'] === null);
$dashAdmin = $dashboardSvc->stats('admin');
check('dashboard stats include finance extras',
    isset($dashAdmin['top_labour'], $dashAdmin['recent_payments']));
$dashViewer = $dashboardSvc->stats('viewer');
check('dashboard hides finance from viewer',
    !isset($dashViewer['top_labour']));
