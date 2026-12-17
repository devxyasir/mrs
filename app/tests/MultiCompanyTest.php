<?php
declare(strict_types=1);

use Mrs\Crypto\FileCipher;
use Mrs\Crypto\PublicId;
use Mrs\Domain\Audit;
use Mrs\Domain\CompanyService;
use Mrs\Domain\DashboardService;
use Mrs\Domain\Db;
use Mrs\Domain\DomainException;
use Mrs\Domain\FileService;
use Mrs\Domain\LabourService;
use Mrs\Domain\PaymentService;
use Mrs\Domain\SchemaUpgrade;

// Multi-company: CRUD/permissions, archive guard, labour assignment
// and company filters (list/search/finance/dashboard), document
// isolation, and the old-schema auto-migration fixture. Runs after
// SharedModeTest, so $apiCall/$adminToken/$viewerToken/$makeSession
// and the seeded first company ($seedCompanyId, one active labour
// $labour2, 50000 fils posted, one company doc) are available.

$companyInput = static fn (string $name): array => [
    'name' => $name, 'owner_name' => 'Bravo Owner',
    'phone' => '+971501111111', 'address' => 'Dubai',
    'licence_no' => '654321', 'email' => null,
];
$throwsCode = static function (string $code, callable $fn): bool {
    try {
        $fn();
        return false;
    } catch (DomainException $e) {
        return $e->errorCode === $code;
    }
};

// --- Permissions: list/get for all roles, changes admin-only ---
[$status, $body] = $apiCall($viewerToken, $viewerCsrf, 'company.list');
check('viewer can list companies', $status === 200
    && count($body['data']['companies']) === 1
    && $body['data']['companies'][0]['id'] === $seedCompanyId);
[$status, $body] = $apiCall($viewerToken, $viewerCsrf, 'company.get', [
    'id' => $seedCompanyId,
]);
check('viewer can get company', $status === 200
    && $body['data']['name'] === 'Fan Al Wisal Manpower');
[$status] = $apiCall(
    $viewerToken, $viewerCsrf, 'company.create', $companyInput('Nope Co')
);
check('viewer cannot create company', $status === 403);
$managerRow = $db->query(
    "SELECT id FROM users WHERE username = 'manager1'"
)->fetch();
[$managerToken, $managerCsrf] = $makeSession((int) $managerRow['id']);
[$status] = $apiCall(
    $managerToken, $managerCsrf, 'company.create',
    $companyInput('Nope Co')
);
check('manager cannot create company', $status === 403);
[$status] = $apiCall($managerToken, $managerCsrf, 'company.list');
check('manager can list companies', $status === 200);

// --- Create (admin, no reauth) + list aggregates ---
[$status, $body] = $apiCall(
    $adminToken, $adminCsrf, 'company.create',
    $companyInput('Bravo Manpower')
);
check('admin creates company without reauth', $status === 200
    && PublicId::isValidHex((string) $body['data']['id']));
$companyB = (string) $body['data']['id'];
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'company.list');
$listed = [];
foreach ($body['data']['companies'] as $entry) {
    $listed[$entry['id']] = $entry;
}
check('company list has both with aggregates', $status === 200
    && count($listed) === 2
    && $listed[$seedCompanyId]['labour_count'] === 1
    && $listed[$seedCompanyId]['total_paid_fils'] === 50000
    && $listed[$seedCompanyId]['total_paid_aed'] === '500.00'
    && $listed[$seedCompanyId]['document_count'] === 1
    && $listed[$companyB]['labour_count'] === 0
    && $listed[$companyB]['total_paid_fils'] === 0
    && $listed[$companyB]['document_count'] === 0
    && $listed[$companyB]['owner_name'] === 'Bravo Owner');

// --- Update needs reauth; with elevation it renames only B ---
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'company.update', [
    'id' => $companyB,
] + $companyInput('Bravo Manpower Services'));
check('company update without reauth rejected', $status === 401
    && $body['code'] === 'E_AUTH');
$elevate = $db->prepare(
    'UPDATE sessions SET elevated_until = :until WHERE token_hash = :th'
);
$elevate->bindValue(':until', date('Y-m-d H:i:s', time() + 3600));
Db::bindBlob($elevate, ':th', hash('sha256', $adminToken, true));
$elevate->execute();
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'company.update', [
    'id' => $companyB,
] + $companyInput('Bravo Manpower Services'));
check('company update with reauth', $status === 200
    && $body['data']['id'] === $companyB);
check('company B renamed, A untouched',
    $companySvc->get($companyB)['name'] === 'Bravo Manpower Services'
    && $companySvc->get($seedCompanyId)['name']
        === 'Fan Al Wisal Manpower'
    && $companySvc->get()['id'] === $seedCompanyId);
check('company get unknown is null',
    $companySvc->get(str_repeat('a', 32)) === null);
check('company update unknown rejected', $throwsCode(
    'E_NOT_FOUND',
    fn () => $companySvc->update(
        str_repeat('a', 32), $companyInput('Ghost Co'), 1, '127.0.0.1'
    )
));

// --- Labour assignment + filters ---
[$status] = $apiCall($adminToken, $adminCsrf, 'labour.create', [
    'full_name' => 'Bravo Worker', 'country' => 'PK',
    'passport' => 'BR1234567', 'eid' => null, 'site' => 'Site Bravo',
    'contact1' => '+971502222222', 'contact2' => null,
]);
check('labour create without company_id rejected', $status === 422);
[$status] = $apiCall($adminToken, $adminCsrf, 'labour.create', [
    'full_name' => 'Bravo Worker', 'country' => 'PK',
    'passport' => 'BR1234567', 'eid' => null, 'site' => 'Site Bravo',
    'contact1' => '+971502222222', 'contact2' => null,
    'company_id' => str_repeat('b', 32),
]);
check('labour create unknown company rejected', $status === 422);
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'labour.create', [
    'full_name' => 'Bravo Worker', 'country' => 'PK',
    'passport' => 'BR1234567', 'eid' => null, 'site' => 'Site Bravo',
    'contact1' => '+971502222222', 'contact2' => null,
    'company_id' => $companyB,
]);
check('labour created in company B', $status === 200);
$labourB = (string) $body['data']['id'];
$recordB = $labourSvc->get($labourB);
check('labour get carries company', $recordB['company_id'] === $companyB
    && $recordB['company_name'] === 'Bravo Manpower Services');
check('labour list company filter',
    $labourSvc->list(null, null, 1, $companyB)['total'] === 1
    && $labourSvc->list(null, null, 1, $seedCompanyId)['total'] === 1
    && $labourSvc->list(null, null, 1)['total'] === 2
    && $labourSvc->list(null, null, 1, str_repeat('c', 32))['total'] === 0);
check('labour list rows carry company',
    $labourSvc->list(null, null, 1, $companyB)['items'][0]['company_id']
        === $companyB);
check('labour search company filter',
    count($labourSvc->search('words', 'Bravo', $companyB)) === 1
    && $labourSvc->search('words', 'Bravo', $seedCompanyId) === []
    && count($labourSvc->search('words', 'Bravo')) === 1);

// Moving a labour record between companies on edit.
$labourB2 = $labourSvc->create([
    'full_name' => 'Charlie Worker', 'country' => 'PK',
    'passport' => 'CH1234567', 'eid' => null, 'site' => 'Site Bravo',
    'contact1' => '+971503333333', 'contact2' => null,
    'company_id' => $companyB,
], 1, '127.0.0.1');
check('labour moved to company A on update', $labourSvc->update($labourB2, [
    'full_name' => 'Charlie Worker', 'country' => 'PK',
    'passport' => 'CH1234567', 'eid' => null, 'site' => 'Site Bravo',
    'contact1' => '+971503333333', 'contact2' => null,
    'company_id' => $seedCompanyId,
], 1, '127.0.0.1')
    && $labourSvc->get($labourB2)['company_id'] === $seedCompanyId
    && $labourSvc->list(null, null, 1, $seedCompanyId)['total'] === 2);
$labourSvc->archive($labourB2, 1, '127.0.0.1');

// --- Finance + dashboard scoping ---
$paymentsSvc->create($labourB, 12345, $today, 'B salary', null, 1, '127.0.0.1');
$financeB = $paymentsSvc->financeList(null, 1, $companyB);
check('finance company filter', $financeB['total'] === 1
    && $financeB['grand_total_fils'] === 12345
    && $financeB['items'][0]['labour_id'] === $labourB
    && $financeB['items'][0]['company_id'] === $companyB
    && $financeB['items'][0]['company_name'] === 'Bravo Manpower Services');
$financeA = $paymentsSvc->financeList(null, 1, $seedCompanyId);
check('finance other company excluded', $financeA['total'] === 1
    && $financeA['grand_total_fils'] === 50000
    && $financeA['items'][0]['company_id'] === $seedCompanyId);
check('finance unfiltered grand total',
    $paymentsSvc->financeList(null, 1)['grand_total_fils'] === 62345);
check('finance search by company name',
    $paymentsSvc->financeList('Services', 1)['total'] === 1);

$dashB = $dashboardSvc->stats('admin', $companyB);
$breakdown = [];
foreach ($dashB['companies'] as $entry) {
    $breakdown[$entry['id']] = $entry;
}
check('dashboard scoped to company B', $dashB['total_labour'] === 1
    && $dashB['month_payments_fils'] === 12345
    && $dashB['grand_total_fils'] === 12345
    && $dashB['expiring_company_docs'] === []
    && $dashB['labour_missing_docs_count'] === 1
    && $dashB['labour_missing_docs'][0]['company_id'] === $companyB);
check('dashboard companies breakdown always present',
    count($breakdown) === 2
    && $breakdown[$seedCompanyId]['labour_count'] === 1
    && $breakdown[$seedCompanyId]['total_paid_fils'] === 50000
    && $breakdown[$companyB]['labour_count'] === 1
    && $breakdown[$companyB]['total_paid_fils'] === 12345
    && $breakdown[$companyB]['name'] === 'Bravo Manpower Services');
$dashA = $dashboardSvc->stats('admin', $seedCompanyId);
check('dashboard scoped to company A', $dashA['total_labour'] === 1
    && $dashA['month_payments_fils'] === 50000
    && count($dashA['expiring_company_docs']) === 1
    && $dashA['expiring_company_docs'][0]['company_id'] === $seedCompanyId);
$dashViewer = $dashboardSvc->stats('viewer', $companyB);
check('dashboard viewer scoped + breakdown, no finance extras',
    $dashViewer['total_labour'] === 1
    && isset($dashViewer['companies'])
    && !isset($dashViewer['top_labour']));
check('dashboard unknown company scopes to nothing',
    $dashboardSvc->stats('admin', str_repeat('d', 32))['total_labour'] === 0);

// --- Company document isolation + legacy owner reference ---
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'file.upload.begin', [
    'owner_type' => 'company', 'owner_id' => $companyB,
    'doc_type' => 'other', 'size' => strlen($cleanPdf),
    'declared_name' => 'b-licence.pdf', 'expires_on' => null,
    'title' => 'B licence',
]);
check('company B doc upload begin', $status === 200);
$docUpload = $body['data']['upload_id'];
[$status] = $apiCall($adminToken, $adminCsrf, 'file.upload.chunk', [
    'upload_id' => $docUpload, 'index' => 0,
    'data_b64' => base64_encode($cleanPdf),
]);
check('company B doc upload chunk', $status === 200);
[$status] = $apiCall($adminToken, $adminCsrf, 'file.upload.end', [
    'upload_id' => $docUpload,
]);
check('company B doc upload end', $status === 200);
$titlesOf = static fn (array $items): array => array_column($items, 'title');
$docsA = $fileSvc->listFiles('admin', 'company', $seedCompanyId);
$docsB = $fileSvc->listFiles('admin', 'company', $companyB);
check('company docs isolated A vs B',
    in_array('Ejari 2026', $titlesOf($docsA), true)
    && !in_array('B licence', $titlesOf($docsA), true)
    && $titlesOf($docsB) === ['B licence']);
check('legacy file list owner 1 maps to first company',
    $titlesOf($fileSvc->listFiles('admin', 'company', '1'))
        === $titlesOf($docsA)
    && $titlesOf($fileSvc->listFiles('admin', 'company', null))
        === $titlesOf($docsA));
$legacyUpload = $fileSvc->beginUpload(
    1, 'admin', 'session-legacy', 'company', '1', 'other',
    strlen($cleanPdf), 'legacy.pdf', null, '127.0.0.1', 'Legacy doc'
);
$fileSvc->uploadChunk($legacyUpload, 0, $cleanPdf, 'session-legacy');
$fileSvc->endUpload($legacyUpload, 'session-legacy', '127.0.0.1');
check('legacy upload lands on first company',
    in_array(
        'Legacy doc',
        $titlesOf($fileSvc->listFiles('admin', 'company', $seedCompanyId)),
        true
    )
    && !in_array(
        'Legacy doc',
        $titlesOf($fileSvc->listFiles('admin', 'company', $companyB)),
        true
    )
    && $companySvc->get($seedCompanyId)['document_count'] === 2
    && $companySvc->get($companyB)['document_count'] === 1);
checkThrows('company doc upload unknown company rejected',
    fn () => $fileSvc->beginUpload(
        1, 'admin', 'session-x', 'company', str_repeat('e', 32), 'other',
        strlen($cleanPdf), 'x.pdf', null, '127.0.0.1', 'X doc'
    ));
// Labour 'other' documents are allowed.
$otherUpload = $fileSvc->beginUpload(
    1, 'manager', 'session-other', 'labour', $labourB, 'other',
    strlen($png), 'other.png', null, '127.0.0.1', 'Other doc'
);
$fileSvc->uploadChunk($otherUpload, 0, $png, 'session-other');
$fileSvc->endUpload($otherUpload, 'session-other', '127.0.0.1');
check('labour other doc stored', in_array(
    'Other doc',
    $titlesOf($fileSvc->listFiles('manager', 'labour', $labourB)),
    true
));

// --- Archive guard + archive flow ---
check('archive blocked by active labour/docs', $throwsCode(
    'E_VALIDATION',
    fn () => $companySvc->archive($companyB, 1, '127.0.0.1')
));
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'company.archive', [
    'id' => $companyB,
]);
check('archive guard via API', $status === 422
    && $body['code'] === 'E_VALIDATION');
$companyC = $companySvc->create($companyInput('Charlie Company'), 1, '127.0.0.1');
$companySvc->archive($companyC, 1, '127.0.0.1');
check('empty company archived and hidden',
    $companySvc->get($companyC) === null
    && !in_array(
        $companyC, array_column($companySvc->list(), 'id'), true
    ));
[$status] = $apiCall($adminToken, $adminCsrf, 'company.get', [
    'id' => $companyC,
]);
check('archived company get 404', $status === 404);
check('labour into archived company rejected', $throwsCode(
    'E_VALIDATION',
    fn () => $labourSvc->create([
        'full_name' => 'Ghost Worker', 'country' => 'PK',
        'passport' => 'GH1234567', 'eid' => null, 'site' => 'Site 1',
        'contact1' => '+971504444444', 'contact2' => null,
        'company_id' => $companyC,
    ], 1, '127.0.0.1')
));
$companyD = $companySvc->create($companyInput('Delta Company'), 1, '127.0.0.1');
$dUpload = $fileSvc->beginUpload(
    1, 'admin', 'session-d2', 'company', $companyD, 'ejari',
    strlen($cleanPdf), 'd.pdf', null, '127.0.0.1', 'D ejari'
);
$fileSvc->uploadChunk($dUpload, 0, $cleanPdf, 'session-d2');
$dMeta = $fileSvc->endUpload($dUpload, 'session-d2', '127.0.0.1');
check('archive blocked by documents only', $throwsCode(
    'E_VALIDATION',
    fn () => $companySvc->archive($companyD, 1, '127.0.0.1')
));
$fileSvc->deleteFile(1, 'admin', $dMeta['id'], '127.0.0.1');
$companySvc->archive($companyD, 1, '127.0.0.1');
check('archive allowed after doc deleted',
    $companySvc->get($companyD) === null);
$companyE = $companySvc->create($companyInput('Echo Company'), 1, '127.0.0.1');
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'company.archive', [
    'id' => $companyE,
]);
check('archive via API with reauth returns empty',
    $status === 200 && $body['data'] === []);
$unelevate = $db->prepare(
    'UPDATE sessions SET elevated_until = NULL WHERE token_hash = :th'
);
Db::bindBlob($unelevate, ':th', hash('sha256', $adminToken, true));
$unelevate->execute();
$companyF = $companySvc->create(
    $companyInput('Foxtrot Company'), 1, '127.0.0.1'
);
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'company.archive', [
    'id' => $companyF,
]);
check('archive without reauth rejected', $status === 401
    && $body['code'] === 'E_AUTH');
$companySvc->archive($companyF, 1, '127.0.0.1');

// --- Old-schema auto-migration fixture ---
$migDb = new PDO('sqlite::memory:', null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);
$migDb->exec('CREATE TABLE company (
    id INTEGER PRIMARY KEY, name_enc BLOB NOT NULL,
    owner_enc BLOB NOT NULL, extra_enc BLOB NOT NULL,
    key_version INTEGER NOT NULL, updated_at TEXT NOT NULL)');
$migDb->exec('CREATE TABLE labour (
    id INTEGER PRIMARY KEY AUTOINCREMENT, public_id BLOB NOT NULL UNIQUE,
    full_name_enc BLOB NOT NULL, name_full_idx BLOB NOT NULL,
    country_enc BLOB NOT NULL, country_idx BLOB NOT NULL,
    passport_enc BLOB NOT NULL, passport_idx BLOB NOT NULL UNIQUE,
    eid_enc BLOB NULL, eid_idx BLOB NULL UNIQUE,
    site_enc BLOB NOT NULL, site_idx BLOB NOT NULL,
    contact1_enc BLOB NULL, contact1_idx BLOB NULL,
    contact2_enc BLOB NULL, contact2_idx BLOB NULL,
    key_version INTEGER NOT NULL, created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    deleted_at TEXT NULL)');
$migDb->exec('CREATE TABLE labour_name_tokens (
    labour_id INTEGER NOT NULL, token_idx BLOB NOT NULL,
    PRIMARY KEY (labour_id, token_idx))');
$migDb->exec('CREATE TABLE files (
    id INTEGER PRIMARY KEY AUTOINCREMENT, public_id BLOB NOT NULL UNIQUE,
    owner_type TEXT NOT NULL, owner_id INTEGER NOT NULL,
    doc_type TEXT NOT NULL, title_enc BLOB NOT NULL, mime TEXT NOT NULL,
    size_bytes INTEGER NOT NULL, rel_path TEXT NOT NULL,
    wrapped_dek BLOB NOT NULL, key_version INTEGER NOT NULL,
    expires_on TEXT NULL, created_by INTEGER NOT NULL,
    created_at TEXT NOT NULL, deleted_at TEXT NULL)');
$migDb->exec('CREATE TABLE payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT, public_id BLOB NOT NULL UNIQUE,
    labour_id INTEGER NOT NULL, amount_fils_enc BLOB NOT NULL,
    paid_on TEXT NOT NULL, description_enc BLOB NOT NULL,
    proof_file_id INTEGER NULL, status TEXT NOT NULL,
    void_reason_enc BLOB NULL, key_version INTEGER NOT NULL,
    created_by INTEGER NOT NULL, created_at TEXT NOT NULL,
    updated_at TEXT NULL, deleted_at TEXT NULL)');
$migDb->exec('CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL)');
$migDb->exec('CREATE TABLE audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
    actor_id INTEGER NULL, action TEXT NOT NULL, entity_type TEXT NULL,
    entity_public_id BLOB NULL, ip_hash BLOB NOT NULL,
    outcome TEXT NOT NULL, prev_hash BLOB NOT NULL, row_hash BLOB NOT NULL)');
$migDb->exec('CREATE TABLE audit_chain_head (
    id INTEGER PRIMARY KEY, last_hash BLOB NOT NULL)');
$migHead = $migDb->prepare(
    'INSERT INTO audit_chain_head (id, last_hash) VALUES (1, :h)'
);
Db::bindBlob($migHead, ':h', str_repeat("\0", 32));
$migHead->execute();

// Legacy single company, encrypted exactly as the old code wrote it
// (fixed public_id AAD, owner_enc AAD column name).
$legacyId = CompanyService::LEGACY_PUBLIC_ID;
$migCompany = $migDb->prepare(
    'INSERT INTO company (id, name_enc, owner_enc, extra_enc,
        key_version, updated_at)
     VALUES (1, :name, :owner, :extra, 1, :now)'
);
Db::bindBlob($migCompany, ':name', $fields->encrypt(
    'Legacy Manpower',
    Mrs\Crypto\FieldCipher::aad('company', 'name_enc', $legacyId)
));
Db::bindBlob($migCompany, ':owner', $fields->encrypt(
    'Legacy Owner',
    Mrs\Crypto\FieldCipher::aad('company', 'owner_enc', $legacyId)
));
Db::bindBlob($migCompany, ':extra', $fields->encrypt(
    (string) json_encode([
        'phone' => '+971505555555', 'address' => 'Deira',
        'licence_no' => '111222', 'email' => null,
    ]),
    Mrs\Crypto\FieldCipher::aad('company', 'extra_enc', $legacyId)
));
$migCompany->bindValue(':now', date('Y-m-d H:i:s'));
$migCompany->execute();

// One legacy labour row + payment + company document (owner_id = 1).
$migLabourPid = PublicId::generateHex();
$migEnc = static fn (string $column, string $value): string =>
    $fields->encrypt(
        $value,
        Mrs\Crypto\FieldCipher::aad('labour', $column, $migLabourPid)
    );
$migLabour = $migDb->prepare(
    'INSERT INTO labour (public_id, full_name_enc, name_full_idx,
        country_enc, country_idx, passport_enc, passport_idx,
        eid_enc, eid_idx, site_enc, site_idx, contact1_enc,
        contact1_idx, contact2_enc, contact2_idx, key_version,
        created_by, created_at, updated_at, deleted_at)
     VALUES (:pid, :name, :name_idx, :country, :country_idx,
        :passport, :passport_idx, NULL, NULL, :site, :site_idx,
        :contact, :contact_idx, NULL, NULL, 1, 1, :now_a, :now_b, NULL)'
);
Db::bindBlob($migLabour, ':pid', PublicId::hexToBinary($migLabourPid));
Db::bindBlob($migLabour, ':name', $migEnc('full_name_enc', 'Legacy Worker'));
Db::bindBlob($migLabour, ':name_idx', $blindIndex->indexText('Legacy Worker'));
Db::bindBlob($migLabour, ':country', $migEnc('country_enc', 'PK'));
Db::bindBlob($migLabour, ':country_idx', $blindIndex->indexText('PK'));
Db::bindBlob($migLabour, ':passport', $migEnc('passport_enc', 'LG1234567'));
Db::bindBlob($migLabour, ':passport_idx', $blindIndex->indexId('LG1234567'));
Db::bindBlob($migLabour, ':site', $migEnc('site_enc', 'Site Legacy'));
Db::bindBlob($migLabour, ':site_idx', $blindIndex->indexText('Site Legacy'));
Db::bindBlob($migLabour, ':contact', $migEnc('contact1_enc', '+971506666666'));
Db::bindBlob(
    $migLabour, ':contact_idx', $blindIndex->indexPhone('+971506666666')
);
$migLabour->bindValue(':now_a', date('Y-m-d H:i:s'));
$migLabour->bindValue(':now_b', date('Y-m-d H:i:s'));
$migLabour->execute();
$migPaymentPid = PublicId::generateHex();
$migPayment = $migDb->prepare(
    'INSERT INTO payments (public_id, labour_id, amount_fils_enc,
        paid_on, description_enc, proof_file_id, status,
        void_reason_enc, key_version, created_by, created_at,
        updated_at, deleted_at)
     VALUES (:pid, 1, :amount, :paid, :desc, NULL, :status, NULL, 1, 1,
        :now, NULL, NULL)'
);
Db::bindBlob($migPayment, ':pid', PublicId::hexToBinary($migPaymentPid));
Db::bindBlob($migPayment, ':amount', $fields->encrypt(
    '77700',
    Mrs\Crypto\FieldCipher::aad(
        'payments', 'amount_fils_enc', $migPaymentPid
    )
));
$migPayment->bindValue(':paid', $today);
Db::bindBlob($migPayment, ':desc', $fields->encrypt(
    'Legacy salary',
    Mrs\Crypto\FieldCipher::aad(
        'payments', 'description_enc', $migPaymentPid
    )
));
$migPayment->bindValue(':status', 'posted');
$migPayment->bindValue(':now', date('Y-m-d H:i:s'));
$migPayment->execute();
$migFilePid = PublicId::generateHex();
$migFile = $migDb->prepare(
    'INSERT INTO files (public_id, owner_type, owner_id, doc_type,
        title_enc, mime, size_bytes, rel_path, wrapped_dek,
        key_version, expires_on, created_by, created_at, deleted_at)
     VALUES (:pid, :ot, 1, :dt, :title, :mime, 100, :rel, :dek, 1,
        NULL, 1, :now, NULL)'
);
Db::bindBlob($migFile, ':pid', PublicId::hexToBinary($migFilePid));
$migFile->bindValue(':ot', 'company');
$migFile->bindValue(':dt', 'trade_licence');
Db::bindBlob($migFile, ':title', $fields->encrypt(
    'Legacy licence',
    Mrs\Crypto\FieldCipher::aad('files', 'title_enc', $migFilePid)
));
$migFile->bindValue(':mime', 'application/pdf');
$migFile->bindValue(':rel', 'company/' . $migFilePid . '.bin');
Db::bindBlob($migFile, ':dek', random_bytes(48));
$migFile->bindValue(':now', date('Y-m-d H:i:s'));
$migFile->execute();

SchemaUpgrade::run($migDb);
$migCompanyCols = array_column(
    $migDb->query('PRAGMA table_info(company)')->fetchAll(), 'name'
);
$migLabourCols = array_column(
    $migDb->query('PRAGMA table_info(labour)')->fetchAll(), 'name'
);
check('migration adds company/labour columns',
    in_array('public_id', $migCompanyCols, true)
    && in_array('owner_name_enc', $migCompanyCols, true)
    && !in_array('owner_enc', $migCompanyCols, true)
    && in_array('created_at', $migCompanyCols, true)
    && in_array('archived_at', $migCompanyCols, true)
    && in_array('company_id', $migLabourCols, true));
$migCompanyRow = $migDb->query('SELECT * FROM company WHERE id = 1')->fetch();
check('migration backfills legacy public_id',
    PublicId::binaryToHex((string) $migCompanyRow['public_id']) === $legacyId);
check('migration assigns labour to company 1',
    (int) $migDb->query('SELECT company_id FROM labour')->fetch()['company_id']
        === 1);

$migAudit = new Audit($migDb, $kms);
$migCompanySvc = new CompanyService($migDb, $kms, $fields, $migAudit);
$migLabourSvc = new LabourService(
    $migDb, $kms, $fields, $blindIndex, $migAudit
);
$migFileSvc = new FileService(
    $migDb, $kms, $fields, new FileCipher($kms), $migAudit, $migLabourSvc,
    $fakeImages, $fakeScanner, $fakePdf,
    $base . '/storage', $base . '/tmp', $base . '/quarantine'
);
$migPaymentsSvc = new PaymentService(
    $migDb, $kms, $fields, $migAudit, $migLabourSvc, $migFileSvc
);
$migDashboardSvc = new DashboardService($migDb, $fields, $migPaymentsSvc);
$migCompany = $migCompanySvc->get($legacyId);
check('migrated company decrypts with legacy AAD',
    $migCompany['name'] === 'Legacy Manpower'
    && $migCompany['owner_name'] === 'Legacy Owner'
    && $migCompany['phone'] === '+971505555555'
    && $migCompany['labour_count'] === 1
    && $migCompany['total_paid_fils'] === 77700
    && $migCompany['document_count'] === 1);
$migRecord = $migLabourSvc->get($migLabourPid);
check('migrated labour carries company',
    $migRecord['company_id'] === $legacyId
    && $migRecord['company_name'] === 'Legacy Manpower');
check('migrated company doc listed under company 1',
    $titlesOf($migFileSvc->listFiles('admin', 'company', $legacyId))
        === ['Legacy licence']);
$migCompanyB = $migCompanySvc->create(
    $companyInput('Migrated Bravo'), 1, '127.0.0.1'
);
check('migrated isolation vs new company',
    $migFileSvc->listFiles('admin', 'company', $migCompanyB) === []
    && $migLabourSvc->list(null, null, 1, $migCompanyB)['total'] === 0
    && $migLabourSvc->list(null, null, 1, $legacyId)['total'] === 1
    && count($migDashboardSvc->stats('admin')['companies']) === 2);
SchemaUpgrade::run($migDb, true);
check('migration idempotent on second run',
    $migCompanySvc->get($legacyId)['name'] === 'Legacy Manpower'
    && (int) $migDb->query(
        'SELECT company_id FROM labour'
    )->fetch()['company_id'] === 1);

// No company row at upgrade time: labour stays unassigned until an
// edit assigns it; pre-existing company docs (owner_id = 1) map to
// the first company created afterwards.
$mig2Db = new PDO('sqlite::memory:', null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);
foreach ([
    'CREATE TABLE company (id INTEGER PRIMARY KEY,
        name_enc BLOB NOT NULL, owner_name_enc BLOB NOT NULL,
        extra_enc BLOB NULL, key_version INTEGER NOT NULL,
        updated_at TEXT NOT NULL)',
    'CREATE TABLE labour (id INTEGER PRIMARY KEY AUTOINCREMENT,
        public_id BLOB NOT NULL UNIQUE, full_name_enc BLOB NOT NULL,
        name_full_idx BLOB NOT NULL, country_enc BLOB NOT NULL,
        country_idx BLOB NOT NULL, passport_enc BLOB NOT NULL,
        passport_idx BLOB NOT NULL UNIQUE, eid_enc BLOB NULL,
        eid_idx BLOB NULL UNIQUE, site_enc BLOB NOT NULL,
        site_idx BLOB NOT NULL, contact1_enc BLOB NULL,
        contact1_idx BLOB NULL, contact2_enc BLOB NULL,
        contact2_idx BLOB NULL, key_version INTEGER NOT NULL,
        created_by INTEGER NOT NULL, created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL, deleted_at TEXT NULL)',
    'CREATE TABLE labour_name_tokens (labour_id INTEGER NOT NULL,
        token_idx BLOB NOT NULL, PRIMARY KEY (labour_id, token_idx))',
    'CREATE TABLE files (id INTEGER PRIMARY KEY AUTOINCREMENT,
        public_id BLOB NOT NULL UNIQUE, owner_type TEXT NOT NULL,
        owner_id INTEGER NOT NULL, doc_type TEXT NOT NULL,
        title_enc BLOB NOT NULL, mime TEXT NOT NULL,
        size_bytes INTEGER NOT NULL, rel_path TEXT NOT NULL,
        wrapped_dek BLOB NOT NULL, key_version INTEGER NOT NULL,
        expires_on TEXT NULL, created_by INTEGER NOT NULL,
        created_at TEXT NOT NULL, deleted_at TEXT NULL)',
    'CREATE TABLE payments (id INTEGER PRIMARY KEY AUTOINCREMENT,
        public_id BLOB NOT NULL UNIQUE, labour_id INTEGER NOT NULL,
        amount_fils_enc BLOB NOT NULL, paid_on TEXT NOT NULL,
        description_enc BLOB NOT NULL, proof_file_id INTEGER NULL,
        status TEXT NOT NULL, void_reason_enc BLOB NULL,
        key_version INTEGER NOT NULL, created_by INTEGER NOT NULL,
        created_at TEXT NOT NULL, updated_at TEXT NULL,
        deleted_at TEXT NULL)',
    'CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL, actor_id INTEGER NULL, action TEXT NOT NULL,
        entity_type TEXT NULL, entity_public_id BLOB NULL,
        ip_hash BLOB NOT NULL, outcome TEXT NOT NULL,
        prev_hash BLOB NOT NULL, row_hash BLOB NOT NULL)',
    'CREATE TABLE audit_chain_head (id INTEGER PRIMARY KEY,
        last_hash BLOB NOT NULL)',
] as $ddl) {
    $mig2Db->exec($ddl);
}
$mig2Head = $mig2Db->prepare(
    'INSERT INTO audit_chain_head (id, last_hash) VALUES (1, :h)'
);
Db::bindBlob($mig2Head, ':h', str_repeat("\0", 32));
$mig2Head->execute();
$mig2LabourPid = PublicId::generateHex();
$mig2Enc = static fn (string $column, string $value): string =>
    $fields->encrypt(
        $value,
        Mrs\Crypto\FieldCipher::aad('labour', $column, $mig2LabourPid)
    );
$mig2Labour = $mig2Db->prepare(
    'INSERT INTO labour (public_id, full_name_enc, name_full_idx,
        country_enc, country_idx, passport_enc, passport_idx,
        eid_enc, eid_idx, site_enc, site_idx, contact1_enc,
        contact1_idx, contact2_enc, contact2_idx, key_version,
        created_by, created_at, updated_at, deleted_at)
     VALUES (:pid, :name, :name_idx, :country, :country_idx,
        :passport, :passport_idx, NULL, NULL, :site, :site_idx,
        :contact, :contact_idx, NULL, NULL, 1, 1, :now_a, :now_b, NULL)'
);
Db::bindBlob($mig2Labour, ':pid', PublicId::hexToBinary($mig2LabourPid));
Db::bindBlob($mig2Labour, ':name', $mig2Enc('full_name_enc', 'Orphan Worker'));
Db::bindBlob($mig2Labour, ':name_idx', $blindIndex->indexText('Orphan Worker'));
Db::bindBlob($mig2Labour, ':country', $mig2Enc('country_enc', 'PK'));
Db::bindBlob($mig2Labour, ':country_idx', $blindIndex->indexText('PK'));
Db::bindBlob($mig2Labour, ':passport', $mig2Enc('passport_enc', 'OR1234567'));
Db::bindBlob($mig2Labour, ':passport_idx', $blindIndex->indexId('OR1234567'));
Db::bindBlob($mig2Labour, ':site', $mig2Enc('site_enc', 'Site Orphan'));
Db::bindBlob($mig2Labour, ':site_idx', $blindIndex->indexText('Site Orphan'));
Db::bindBlob($mig2Labour, ':contact', $mig2Enc('contact1_enc', '+971507777777'));
Db::bindBlob(
    $mig2Labour, ':contact_idx', $blindIndex->indexPhone('+971507777777')
);
$mig2Labour->bindValue(':now_a', date('Y-m-d H:i:s'));
$mig2Labour->bindValue(':now_b', date('Y-m-d H:i:s'));
$mig2Labour->execute();
$mig2FilePid = PublicId::generateHex();
$mig2File = $mig2Db->prepare(
    'INSERT INTO files (public_id, owner_type, owner_id, doc_type,
        title_enc, mime, size_bytes, rel_path, wrapped_dek,
        key_version, expires_on, created_by, created_at, deleted_at)
     VALUES (:pid, :ot, 1, :dt, :title, :mime, 100, :rel, :dek, 1,
        NULL, 1, :now, NULL)'
);
Db::bindBlob($mig2File, ':pid', PublicId::hexToBinary($mig2FilePid));
$mig2File->bindValue(':ot', 'company');
$mig2File->bindValue(':dt', 'ejari');
Db::bindBlob($mig2File, ':title', $fields->encrypt(
    'Orphan ejari',
    Mrs\Crypto\FieldCipher::aad('files', 'title_enc', $mig2FilePid)
));
$mig2File->bindValue(':mime', 'application/pdf');
$mig2File->bindValue(':rel', 'company/' . $mig2FilePid . '.bin');
Db::bindBlob($mig2File, ':dek', random_bytes(48));
$mig2File->bindValue(':now', date('Y-m-d H:i:s'));
$mig2File->execute();

SchemaUpgrade::run($mig2Db);
$mig2Audit = new Audit($mig2Db, $kms);
$mig2CompanySvc = new CompanyService($mig2Db, $kms, $fields, $mig2Audit);
$mig2LabourSvc = new LabourService(
    $mig2Db, $kms, $fields, $blindIndex, $mig2Audit
);
$mig2FileSvc = new FileService(
    $mig2Db, $kms, $fields, new FileCipher($kms), $mig2Audit,
    $mig2LabourSvc, $fakeImages, $fakeScanner, $fakePdf,
    $base . '/storage', $base . '/tmp', $base . '/quarantine'
);
check('no-company migration leaves labour unassigned',
    $mig2Db->query('SELECT company_id FROM labour')->fetch()['company_id']
        === null
    && $mig2LabourSvc->get($mig2LabourPid)['company_id'] === null
    && $mig2CompanySvc->get()['name'] === null
    && $mig2CompanySvc->list() === []);
$mig2CompanyId = $mig2CompanySvc->create(
    $companyInput('First Company'), 1, '127.0.0.1'
);
check('pre-existing company docs map to first created company',
    $titlesOf($mig2FileSvc->listFiles('admin', 'company', $mig2CompanyId))
        === ['Orphan ejari']);
check('edit assigns unassigned labour', $mig2LabourSvc->update(
    $mig2LabourPid,
    [
        'full_name' => 'Orphan Worker', 'country' => 'PK',
        'passport' => 'OR1234567', 'eid' => null,
        'site' => 'Site Orphan', 'contact1' => '+971507777777',
        'contact2' => null, 'company_id' => $mig2CompanyId,
    ],
    1,
    '127.0.0.1'
) && $mig2LabourSvc->get($mig2LabourPid)['company_id'] === $mig2CompanyId);
