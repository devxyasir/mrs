<?php
declare(strict_types=1);

use Mrs\Crypto\PublicId;
use Mrs\Domain\Db;
use Mrs\Security\Rbac;

// Print reports: labour list / statement / combined / company,
// grouping + subtotals + grand total, voided shown but excluded,
// deleted excluded, date range, role narrowing, audit. Runs after
// DeleteTest, so $apiCall/$makeSession/$adminToken/$viewerToken/
// $managerToken and $base/$db/$fields are available; the admin
// session was elevated there.

// Fresh admin session: earlier suites drained the shared session's
// HTTP rate bucket; a new session starts full. Elevate it for the
// void/delete fixture calls.
[$adminToken, $adminCsrf] = $makeSession(1);
$repElevate = $db->prepare(
    'UPDATE sessions SET elevated_until = :until WHERE token_hash = :th'
);
$repElevate->bindValue(':until', date('Y-m-d H:i:s', time() + 3600));
Db::bindBlob($repElevate, ':th', hash('sha256', $adminToken, true));
$repElevate->execute();

check('report generate all roles in matrix',
    Rbac::allowed('admin', 'report.generate')
    && Rbac::allowed('manager', 'report.generate')
    && Rbac::allowed('accountant', 'report.generate')
    && Rbac::allowed('viewer', 'report.generate'));

$reportCompany = static fn (string $name): array => [
    'name' => $name, 'owner_name' => 'Report Owner',
    'phone' => '+971502222222', 'address' => 'Dubai',
    'licence_no' => '777001', 'email' => null,
];
[, $body] = $apiCall($adminToken, $adminCsrf, 'company.create',
    $reportCompany('Report Alpha Co'));
$repCompanyA = (string) $body['data']['id'];
[, $body] = $apiCall($adminToken, $adminCsrf, 'company.create',
    $reportCompany('Report Beta Co'));
$repCompanyB = (string) $body['data']['id'];

$repLabour = static function (
    string $name,
    string $passport,
    string $companyId
) use ($apiCall, $adminToken, $adminCsrf): string {
    [, $body] = $apiCall($adminToken, $adminCsrf, 'labour.create', [
        'full_name' => $name, 'country' => 'PK',
        'passport' => $passport, 'eid' => null, 'site' => 'Site Rep',
        'contact1' => '+971503333333', 'contact2' => null,
        'company_id' => $companyId,
    ]);
    return (string) $body['data']['id'];
};
$repWorker1 = $repLabour('Report Worker One', 'REP111111', $repCompanyA);
$repWorker2 = $repLabour('Report Worker Two', 'REP222222', $repCompanyA);
$repWorker3 = $repLabour('Report Worker Three', 'REP333333', $repCompanyB);

$repPay = static function (
    string $labourId,
    string $amount,
    string $paidOn,
    string $description
) use ($apiCall, $adminToken, $adminCsrf): string {
    [, $body] = $apiCall($adminToken, $adminCsrf, 'payment.create', [
        'labour_id' => $labourId, 'amount' => $amount,
        'paid_on' => $paidOn, 'description' => $description,
        'proof_file_id' => null,
    ]);
    return (string) $body['data']['id'];
};
// Worker 1: 1000 + 500 posted, 200 voided, 300 deleted.
$repPay($repWorker1, '1000.00', '2026-01-10', 'January salary');
$repPay($repWorker1, '500.00', '2026-02-10', 'February salary');
$repVoided = $repPay($repWorker1, '200.00', '2026-02-11', 'Wrong amount');
$repDeleted = $repPay($repWorker1, '300.00', '2026-02-12', 'Duplicate');
$repPay($repWorker2, '750.00', '2026-02-15', 'February salary');
$repPay($repWorker3, '900.00', '2026-02-20', 'February salary');
[$status] = $apiCall($adminToken, $adminCsrf, 'payment.void', [
    'id' => $repVoided, 'reason' => 'Entered twice',
]);
check('report fixture void', $status === 200);
[$status] = $apiCall($adminToken, $adminCsrf, 'payment.delete', [
    'id' => $repDeleted,
]);
check('report fixture delete', $status === 200);

// Labour document for worker 1 (seeded row, like DeleteTest).
$repRow = $db->prepare('SELECT id FROM labour WHERE public_id = :pid');
Db::bindBlob($repRow, ':pid', PublicId::hexToBinary($repWorker1));
$repRow->execute();
$repWorker1Internal = (int) $repRow->fetch()['id'];
$repDocPid = PublicId::generateHex();
$repDoc = $db->prepare(
    'INSERT INTO files (public_id, owner_type, owner_id, doc_type,
        title_enc, mime, size_bytes, rel_path, wrapped_dek,
        key_version, expires_on, created_by, created_at, deleted_at)
     VALUES (:pid, :ot, :oid, :dt, :title, :mime, 10, :rel, :dek,
        1, NULL, 1, :now, NULL)'
);
Db::bindBlob($repDoc, ':pid', PublicId::hexToBinary($repDocPid));
$repDoc->bindValue(':ot', 'labour');
$repDoc->bindValue(':oid', $repWorker1Internal, PDO::PARAM_INT);
$repDoc->bindValue(':dt', 'passport');
Db::bindBlob($repDoc, ':title', $fields->encrypt(
    'Worker One passport',
    Mrs\Crypto\FieldCipher::aad('files', 'title_enc', $repDocPid)
));
$repDoc->bindValue(':mime', 'application/pdf');
$repDoc->bindValue(':rel', 'labour/rep-doc.bin');
Db::bindBlob($repDoc, ':dek', random_bytes(48));
$repDoc->bindValue(':now', date('Y-m-d H:i:s'));
$repDoc->execute();
@mkdir($base . '/storage/labour', 0700, true);
file_put_contents($base . '/storage/labour/rep-doc.bin', 'ciphertext');

$repGroup = static function (array $report, string $companyId): ?array {
    foreach ($report['companies'] as $group) {
        if (($group['company']['id'] ?? null) === $companyId) {
            return $group;
        }
    }
    return null;
};
$repPerson = static function (array $group, string $labourId): ?array {
    foreach ($group['labour'] as $person) {
        if ($person['id'] === $labourId) {
            return $person;
        }
    }
    return null;
};

// --- Combined, scoped to company A ---
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'report.generate', [
    'kind' => 'combined', 'company_id' => $repCompanyA,
]);
$rep = $body['data'] ?? [];
check('combined report ok', $status === 200
    && ($rep['kind'] ?? null) === 'combined'
    && ($rep['include_payments'] ?? null) === true
    && ($rep['filters']['company_name'] ?? null) === 'Report Alpha Co'
    && ($rep['generated_by'] ?? null) !== null);
check('combined summary totals', ($rep['summary']['labour_count'] ?? null) === 2
    && ($rep['summary']['payment_count'] ?? null) === 3
    && ($rep['summary']['voided_count'] ?? null) === 1
    && ($rep['summary']['grand_total_fils'] ?? null) === 225000
    && ($rep['summary']['grand_total_aed'] ?? null) === '2,250.00');
$repGroupA = $repGroup($rep, $repCompanyA);
check('combined group subtotal', $repGroupA !== null
    && $repGroupA['subtotal_fils'] === 225000
    && $repGroupA['labour_count'] === 2
    && $repGroupA['company']['owner_name'] === 'Report Owner');
$repOne = $repGroupA === null ? null : $repPerson($repGroupA, $repWorker1);
check('combined worker totals exclude voided+deleted', $repOne !== null
    && $repOne['total_paid_fils'] === 150000
    && $repOne['payment_count'] === 2
    && $repOne['voided_count'] === 1
    && count($repOne['payments']) === 3);
$repStatuses = $repOne === null ? []
    : array_column($repOne['payments'], 'status');
check('voided listed marked, deleted absent',
    $repStatuses === ['posted', 'posted', 'voided']
    && ($repOne['payments'][2]['void_reason'] ?? null) === 'Entered twice');
check('labour info + document status in report', $repOne !== null
    && $repOne['passport'] === 'REP111111'
    && $repOne['contact1'] === '+971503333333'
    && $repOne['document_status']['passport'] === true
    && $repOne['document_status']['id'] === false
    && ($repOne['documents'][0]['title'] ?? null)
        === 'Worker One passport');

// --- Combined all companies: grouping + grand total ---
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'report.generate', [
    'kind' => 'combined',
]);
$repAll = $body['data'] ?? [];
$repGroupB = $repGroup($repAll, $repCompanyB);
check('combined all groups both report companies', $status === 200
    && $repGroupB !== null
    && $repGroupB['subtotal_fils'] === 90000
    && $repGroup($repAll, $repCompanyA) !== null);

// --- Date range narrows payments and totals ---
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'report.generate', [
    'kind' => 'combined', 'company_id' => $repCompanyA,
    'date_from' => '2026-02-01', 'date_to' => '2026-02-28',
]);
$repFeb = $body['data'] ?? [];
check('date range totals', $status === 200
    && ($repFeb['summary']['grand_total_fils'] ?? null) === 125000
    && ($repFeb['summary']['payment_count'] ?? null) === 2);
[$status] = $apiCall($adminToken, $adminCsrf, 'report.generate', [
    'kind' => 'combined',
    'date_from' => '2026-03-01', 'date_to' => '2026-02-01',
]);
check('reversed date range rejected', $status === 422);

// --- Statement for one labour ---
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'report.generate', [
    'kind' => 'statement', 'labour_id' => $repWorker3,
]);
$repStmt = $body['data'] ?? [];
check('statement single labour', $status === 200
    && ($repStmt['summary']['labour_count'] ?? null) === 1
    && ($repStmt['summary']['grand_total_fils'] ?? null) === 90000
    && ($repStmt['companies'][0]['labour'][0]['full_name'] ?? null)
        === 'Report Worker Three');
[$status] = $apiCall($adminToken, $adminCsrf, 'report.generate', [
    'kind' => 'statement', 'labour_id' => str_repeat('b', 32),
]);
check('statement unknown labour 404', $status === 404);

// --- Company report ---
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'report.generate', [
    'kind' => 'company', 'company_id' => $repCompanyB,
]);
$repCo = $body['data'] ?? [];
check('company report scoped', $status === 200
    && ($repCo['summary']['labour_count'] ?? null) === 1
    && ($repCo['companies'][0]['company']['name'] ?? null)
        === 'Report Beta Co'
    && ($repCo['companies'][0]['subtotal_fils'] ?? null) === 90000);
[$status] = $apiCall($adminToken, $adminCsrf, 'report.generate', [
    'kind' => 'company',
]);
check('company report needs company', $status === 422);

// --- Labour list: viewer gets no payment figures ---
[$status, $body] = $apiCall($viewerToken, $viewerCsrf, 'report.generate', [
    'kind' => 'labour_list', 'company_id' => $repCompanyA,
]);
$repViewer = $body['data'] ?? [];
$repViewerGroup = $repGroup($repViewer, $repCompanyA);
$repViewerOne = $repViewerGroup === null ? null
    : $repPerson($repViewerGroup, $repWorker1);
check('viewer labour list without payments', $status === 200
    && ($repViewer['include_payments'] ?? null) === false
    && ($repViewer['summary']['grand_total_fils'] ?? null) === null
    && $repViewerOne !== null
    && $repViewerOne['total_paid_fils'] === null
    && $repViewerOne['payments'] === []
    && $repViewerOne['document_status']['passport'] === true);
foreach (['combined', 'statement', 'company'] as $repKind) {
    [$status] = $apiCall($viewerToken, $viewerCsrf, 'report.generate', [
        'kind' => $repKind,
        'company_id' => $repCompanyA,
        'labour_id' => $repWorker1,
    ]);
    check('viewer cannot print ' . $repKind, $status === 403);
}

// --- Accountant: payments yes, labour documents no ---
$db->exec("INSERT INTO users (public_id, username, pw_hash,
    totp_secret_enc, recovery_hashes_enc, role, status, created_at,
    updated_at) VALUES (randomblob(16), 'accountant1', 'x', x'00',
    x'00', 'accountant', 'active', '2026-01-01', '2026-01-01')");
$repAccountantId = (int) $db->lastInsertId();
[$repAccToken, $repAccCsrf] = $makeSession($repAccountantId);
[$status, $body] = $apiCall($repAccToken, $repAccCsrf, 'report.generate', [
    'kind' => 'statement', 'labour_id' => $repWorker1,
]);
$repAcc = $body['data'] ?? [];
$repAccOne = $repAcc['companies'][0]['labour'][0] ?? null;
check('accountant statement without documents', $status === 200
    && ($repAcc['include_documents'] ?? null) === false
    && $repAccOne !== null
    && $repAccOne['documents'] === []
    && $repAccOne['document_status'] === null
    && $repAccOne['total_paid_fils'] === 150000);

// --- Manager can print combined; unknown kind rejected ---
[$status] = $apiCall($managerToken, $managerCsrf, 'report.generate', [
    'kind' => 'combined', 'company_id' => $repCompanyA,
]);
check('manager combined report', $status === 200);
[$status] = $apiCall($adminToken, $adminCsrf, 'report.generate', [
    'kind' => 'everything',
]);
check('unknown report kind rejected', $status === 422);

// --- Generation is audited ---
$repAudit = $db->prepare(
    'SELECT COUNT(*) AS c FROM audit_log WHERE action = :action'
);
$repAudit->execute([':action' => 'report.generate']);
check('report generation audited',
    (int) $repAudit->fetch()['c'] >= 5);
