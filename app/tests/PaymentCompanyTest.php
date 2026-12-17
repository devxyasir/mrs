<?php
declare(strict_types=1);

use Mrs\Domain\DashboardService;
use Mrs\Domain\PaymentService;
use Mrs\Security\Rbac;

$db->exec('CREATE TABLE payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT, public_id BLOB NOT NULL UNIQUE,
    labour_id INTEGER NOT NULL, amount_fils_enc BLOB NOT NULL,
    paid_on TEXT NOT NULL, description_enc BLOB NOT NULL,
    proof_file_id INTEGER NULL, status TEXT NOT NULL,
    void_reason_enc BLOB NULL, key_version INTEGER NOT NULL,
    created_by INTEGER NOT NULL, created_at TEXT NOT NULL,
    updated_at TEXT NULL, deleted_at TEXT NULL)');
$paymentsSvc = new PaymentService(
    $db, $kms, $fields, $audit, $labourSvc, $fileSvc
);
// $companySvc + seeded first company come from LabourFileTest.
$dashboardSvc = new DashboardService($db, $fields, $paymentsSvc);

$labour2 = $labourSvc->create([
    'full_name' => 'José Rizal', 'country' => 'PH',
    'passport' => 'P1234567A', 'eid' => null, 'site' => 'Site 4 Dubai',
    'contact1' => '+639171234567', 'contact2' => null,
    'company_id' => $seedCompanyId,
], 1, '127.0.0.1');

// --- Exact search (SPEC 1) ---
check('search by passport exact',
    count($labourSvc->search('id', 'p1234567a')) === 1);
check('search by passport partial no match',
    $labourSvc->search('id', 'P1234567') === []);
check('search full name exact',
    count($labourSvc->search('name', 'jose rizal')) === 1);
check('search full name partial no match',
    $labourSvc->search('name', 'Jose') === []);
check('search whole word',
    count($labourSvc->search('words', 'Rizal')) === 1);
check('search partial word no match',
    $labourSvc->search('words', 'Riz') === []);
check('search two words AND',
    count($labourSvc->search('words', 'Jose Rizal')) === 1);
check('search words wrong combo',
    $labourSvc->search('words', 'Jose Khan') === []);

// --- Payments ---
$today = date('Y-m-d');
$payId = $paymentsSvc->create(
    $labour2, 150050, $today, 'Salary advance', null, 1, '127.0.0.1'
);
$payList = $paymentsSvc->list($labour2, 1);
check('payment listed', $payList['total'] === 1
    && $payList['items'][0]['amount_fils'] === 150050
    && $payList['items'][0]['amount_aed'] === '1,500.50');
$rawPay = $db->query('SELECT amount_fils_enc FROM payments')->fetch();
check('amount encrypted at rest',
    !str_contains((string) $rawPay['amount_fils_enc'], '150050'));

// Staged proof attach.
$proofUpload = $fileSvc->beginUpload(
    1, 'accountant', 'session-b', 'staged', null, 'payment_proof',
    strlen($png), 'proof.png', null, '127.0.0.1', 'Payment proof'
);
$fileSvc->uploadChunk($proofUpload, 0, $png, 'session-b');
$proofMeta = $fileSvc->endUpload($proofUpload, 'session-b', '127.0.0.1');
$pay2 = $paymentsSvc->create(
    $labour2, 50000, $today, 'Bonus', $proofMeta['id'], 1, '127.0.0.1'
);
$items = $paymentsSvc->list($labour2, 1)['items'];
$withProof = array_filter(
    $items, static fn (array $i): bool => $i['id'] === $pay2
);
check('proof attached', array_values($withProof)[0]['proof_file_id']
    === $proofMeta['id']);
checkThrows('proof reuse rejected', fn () => $paymentsSvc->create(
    $labour2, 100, $today, 'x', $proofMeta['id'], 1, '127.0.0.1'
));

// Void: immutable posted, void once with reason.
check('void payment', $paymentsSvc->void($payId, 'wrong amount', 1, '127.0.0.1'));
check('double void rejected',
    !$paymentsSvc->void($payId, 'again', 1, '127.0.0.1'));
$totals = $paymentsSvc->totals();
check('month total excludes voided', $totals['month_total_fils'] === 50000);
check('by_month has 12 entries', count($totals['by_month']) === 12);

// --- Company ---
check('seeded company is first', $companySvc->get()['id'] === $seedCompanyId
    && $companySvc->get()['name'] === 'Seed Company');
$companySvc->update(null, [
    'name' => 'Fan Al Wisal Manpower', 'owner_name' => 'Owner Name',
    'phone' => '+971500000000', 'address' => 'Dubai',
    'licence_no' => '123456', 'email' => null,
], 1, '127.0.0.1');
$company = $companySvc->get();
check('company round trip', $company['name'] === 'Fan Al Wisal Manpower'
    && $company['licence_no'] === '123456'
    && $company['id'] === $seedCompanyId
    && $company['labour_count'] === 1
    && $company['total_paid_fils'] === 50000);

// Company doc with near expiry for dashboard.
$ejariUpload = $fileSvc->beginUpload(
    1, 'admin', 'session-c', 'company', null, 'ejari',
    strlen($cleanPdf), 'ejari.pdf',
    date('Y-m-d', strtotime('+30 days')), '127.0.0.1', 'Ejari 2026'
);
$fileSvc->uploadChunk($ejariUpload, 0, $cleanPdf, 'session-c');
$fileSvc->endUpload($ejariUpload, 'session-c', '127.0.0.1');
checkThrows('manager cannot upload company doc', fn () => $fileSvc->beginUpload(
    1, 'manager', 'session-d', 'company', null, 'ejari',
    strlen($cleanPdf), 'ejari.pdf', null, '127.0.0.1', 'Ejari'
));

// --- Dashboard ---
$stats = $dashboardSvc->stats('admin');
check('dashboard total labour', $stats['total_labour'] === 1);
check('dashboard month payments', $stats['month_payments_fils'] === 50000);
check('dashboard expiring docs',
    count($stats['expiring_company_docs']) === 1);
check('dashboard missing docs', $stats['labour_missing_docs_count'] === 1);
check('dashboard recent audit admin', isset($stats['recent_audit']));
$statsViewer = $dashboardSvc->stats('viewer');
check('dashboard no audit for viewer', !isset($statsViewer['recent_audit']));

// --- Audit list + user list/reset ---
$auditList = $audit->listEntries(null, null, null, 'payment.void', 1);
check('audit filter action', $auditList['total'] >= 1
    && $auditList['items'][0]['action'] === 'payment.void');
$userList = $users->listUsers();
check('user list', count($userList) >= 2);
$managerPublic = null;
foreach ($userList as $u) {
    if ($u['username'] === 'manager1') {
        $managerPublic = $u['id'];
    }
}
check('user reset sets password directly',
    $users->resetUser(1, (string) $managerPublic, 'reset password 456',
        '127.0.0.1', $auth));
check('login with admin-set reset password',
    $auth->login('manager1', 'reset password 456', '127.0.0.1', 'test') !== null);

// --- Handler coverage: every RBAC action has a handler (except the
// binary chunk frame, handled by the gateway). ---
$handlerDir = dirname(__DIR__) . '/src/Handlers';
$covered = [];
foreach (glob($handlerDir . '/*.php') as $file) {
    $code = (string) file_get_contents($file);
    if (preg_match("/const ACTION = '([^']+)'/", $code, $m) === 1) {
        $covered[] = $m[1];
    }
}
$missing = array_diff(Rbac::actions(), $covered, ['file.upload.chunk']);
check('all actions have handlers', $missing === []);
