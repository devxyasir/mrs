<?php
declare(strict_types=1);

use Mrs\Crypto\PublicId;
use Mrs\Domain\Db;
use Mrs\Security\Rbac;

// Permanent delete: labour (cascade payments/documents/proofs +
// stored files) and company (blocked by labour, documents deleted
// with it). Admin-only + re-auth. Runs after MultiCompanyTest, so
// $apiCall/$makeSession/$adminToken/$viewerToken/$managerToken and
// $base/$db/$fields are available; admin session was elevated there.

check('labour delete admin only + reauth',
    Rbac::allowed('admin', 'labour.delete')
    && !Rbac::allowed('manager', 'labour.delete')
    && Rbac::requiresReauth('labour.delete'));
check('company delete admin only + reauth',
    Rbac::allowed('admin', 'company.delete')
    && !Rbac::allowed('manager', 'company.delete')
    && Rbac::requiresReauth('company.delete'));

$delCompanyInput = static fn (string $name): array => [
    'name' => $name, 'owner_name' => 'Delete Owner',
    'phone' => null, 'address' => null,
    'licence_no' => null, 'email' => null,
];
[, $body] = $apiCall(
    $adminToken, $adminCsrf, 'company.create',
    $delCompanyInput('Delete Test Co')
);
$delCompanyId = (string) $body['data']['id'];
[, $body] = $apiCall($adminToken, $adminCsrf, 'labour.create', [
    'full_name' => 'Delete Me Worker', 'country' => 'PK',
    'passport' => 'DEL123456', 'eid' => null, 'site' => 'Site Del',
    'contact1' => '+971509999999', 'contact2' => null,
    'company_id' => $delCompanyId,
]);
$delLabourId = (string) $body['data']['id'];
[, $body] = $apiCall($adminToken, $adminCsrf, 'payment.create', [
    'labour_id' => $delLabourId, 'amount' => '750.00',
    'paid_on' => date('Y-m-d'), 'description' => 'Delete test pay',
    'proof_file_id' => null,
]);
check('delete-test payment created', isset($body['data']['id']));

// Stored files: one labour document, one payment proof, one company
// document, each with a real file under storage.
$delLabourRow = $db->prepare(
    'SELECT id FROM labour WHERE public_id = :pid'
);
Db::bindBlob($delLabourRow, ':pid', PublicId::hexToBinary($delLabourId));
$delLabourRow->execute();
$delLabourInternal = (int) $delLabourRow->fetch()['id'];
$delCompanyRow = $db->prepare(
    'SELECT id FROM company WHERE public_id = :pid'
);
Db::bindBlob($delCompanyRow, ':pid', PublicId::hexToBinary($delCompanyId));
$delCompanyRow->execute();
$delCompanyInternal = (int) $delCompanyRow->fetch()['id'];
$delPaymentRow = $db->prepare(
    'SELECT id FROM payments WHERE labour_id = :lid'
);
$delPaymentRow->execute([':lid' => $delLabourInternal]);
$delPaymentInternal = (int) $delPaymentRow->fetch()['id'];

$seedFile = static function (
    string $ownerType,
    int $ownerId,
    string $docType,
    string $rel
) use ($db, $fields, $base): void {
    $pid = PublicId::generateHex();
    $stmt = $db->prepare(
        'INSERT INTO files (public_id, owner_type, owner_id, doc_type,
            title_enc, mime, size_bytes, rel_path, wrapped_dek,
            key_version, expires_on, created_by, created_at, deleted_at)
         VALUES (:pid, :ot, :oid, :dt, :title, :mime, 10, :rel, :dek,
            1, NULL, 1, :now, NULL)'
    );
    Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($pid));
    $stmt->bindValue(':ot', $ownerType);
    $stmt->bindValue(':oid', $ownerId, PDO::PARAM_INT);
    $stmt->bindValue(':dt', $docType);
    Db::bindBlob($stmt, ':title', $fields->encrypt(
        'Seeded doc',
        Mrs\Crypto\FieldCipher::aad('files', 'title_enc', $pid)
    ));
    $stmt->bindValue(':mime', 'application/pdf');
    $stmt->bindValue(':rel', $rel);
    Db::bindBlob($stmt, ':dek', random_bytes(48));
    $stmt->bindValue(':now', date('Y-m-d H:i:s'));
    $stmt->execute();
    $abs = $base . '/storage/' . $rel;
    if (!is_dir(dirname($abs))) {
        mkdir(dirname($abs), 0700, true);
    }
    file_put_contents($abs, 'encrypted-bytes');
};
$seedFile('labour', $delLabourInternal, 'passport', 'labour/del-doc.bin');
$seedFile('payment', $delPaymentInternal, 'payment_proof', 'payment/del-proof.bin');
$seedFile('company', $delCompanyInternal, 'ejari', 'company/del-co.bin');

// Counts surface on labour.get for the confirm popup.
[, $body] = $apiCall($adminToken, $adminCsrf, 'labour.get', [
    'id' => $delLabourId,
]);
check('labour get carries delete counts',
    ($body['data']['payment_count'] ?? null) === 1
    && ($body['data']['document_count'] ?? null) === 1);

// Non-admin forbidden; admin without re-auth rejected.
[$status] = $apiCall($managerToken, $managerCsrf, 'labour.delete', [
    'id' => $delLabourId,
]);
check('manager cannot delete labour', $status === 403);
[$status] = $apiCall($viewerToken, $viewerCsrf, 'company.delete', [
    'id' => $delCompanyId,
]);
check('viewer cannot delete company', $status === 403);
[$freshToken, $freshCsrf] = $makeSession(1);
[$status, $body] = $apiCall($freshToken, $freshCsrf, 'labour.delete', [
    'id' => $delLabourId,
]);
check('labour delete without reauth rejected', $status === 401
    && $body['code'] === 'E_AUTH');
[$status] = $apiCall($freshToken, $freshCsrf, 'company.delete', [
    'id' => $delCompanyId,
]);
check('company delete without reauth rejected', $status === 401);

// Elevate the admin session for re-auth actions.
$elevate = $db->prepare(
    'UPDATE sessions SET elevated_until = :until WHERE token_hash = :th'
);
$elevate->bindValue(':until', date('Y-m-d H:i:s', time() + 3600));
Db::bindBlob($elevate, ':th', hash('sha256', $adminToken, true));
$elevate->execute();

// Company with labour is blocked, nothing deleted.
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'company.delete', [
    'id' => $delCompanyId,
]);
check('company delete blocked while labour exists', $status === 422
    || ($body['code'] ?? '') === 'E_VALIDATION');
[, $body] = $apiCall($adminToken, $adminCsrf, 'company.get', [
    'id' => $delCompanyId,
]);
check('blocked company still exists with counts',
    ($body['data']['total_labour_count'] ?? null) === 1
    && ($body['data']['document_count'] ?? null) === 1);

// Dashboard totals before labour delete include his payment.
[, $before] = $apiCall($adminToken, $adminCsrf, 'dashboard.stats');
$beforeMonth = (int) $before['data']['month_payments_fils'];
$beforeLabour = (int) $before['data']['total_labour'];

// Delete the labour: cascade everything.
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'labour.delete', [
    'id' => $delLabourId,
]);
check('admin deletes labour with counts', $status === 200
    && ($body['data']['deleted'] ?? false) === true
    && ($body['data']['payments'] ?? null) === 1
    && ($body['data']['documents'] ?? null) === 1);
[$status] = $apiCall($adminToken, $adminCsrf, 'labour.get', [
    'id' => $delLabourId,
]);
check('deleted labour is gone', $status === 404);
$count = static function (string $sql, array $params = []) use ($db): int {
    $stmt = $db->prepare($sql);
    $stmt->execute($params);
    return (int) $stmt->fetch()['c'];
};
check('labour rows cascaded',
    $count('SELECT COUNT(*) AS c FROM labour WHERE id = :id',
        [':id' => $delLabourInternal]) === 0
    && $count('SELECT COUNT(*) AS c FROM payments WHERE labour_id = :id',
        [':id' => $delLabourInternal]) === 0
    && $count('SELECT COUNT(*) AS c FROM labour_name_tokens
               WHERE labour_id = :id', [':id' => $delLabourInternal]) === 0
    && $count("SELECT COUNT(*) AS c FROM files
               WHERE (owner_type = 'labour' AND owner_id = :a)
                  OR (owner_type = 'payment' AND owner_id = :b)",
        [':a' => $delLabourInternal, ':b' => $delPaymentInternal]) === 0);
check('stored labour/proof files removed',
    !is_file($base . '/storage/labour/del-doc.bin')
    && !is_file($base . '/storage/payment/del-proof.bin')
    && is_file($base . '/storage/company/del-co.bin'));
[, $after] = $apiCall($adminToken, $adminCsrf, 'dashboard.stats');
check('dashboard totals drop after labour delete',
    (int) $after['data']['month_payments_fils'] === $beforeMonth - 75000
    && (int) $after['data']['total_labour'] === $beforeLabour - 1);
check('labour delete audited', $count(
    "SELECT COUNT(*) AS c FROM audit_log
     WHERE action = 'labour.delete' AND outcome = 'ok'"
) >= 1);
// Passport freed for re-creation after permanent delete.
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'labour.create', [
    'full_name' => 'Delete Me Worker', 'country' => 'PK',
    'passport' => 'DEL123456', 'eid' => null, 'site' => 'Site Del',
    'contact1' => '+971509999999', 'contact2' => null,
    'company_id' => $delCompanyId,
]);
check('passport reusable after permanent delete', $status === 200);
$recreatedId = (string) ($body['data']['id'] ?? '');
// Archived labour can also be permanently deleted.
$apiCall($adminToken, $adminCsrf, 'labour.archive', ['id' => $recreatedId]);
[$status] = $apiCall($adminToken, $adminCsrf, 'labour.delete', [
    'id' => $recreatedId,
]);
check('archived labour deletable', $status === 200);

// Now the company has documents only: delete removes both.
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'company.delete', [
    'id' => $delCompanyId,
]);
check('company with only documents deletes', $status === 200
    && ($body['data']['documents'] ?? null) === 1);
check('company rows and stored doc removed',
    $count('SELECT COUNT(*) AS c FROM company WHERE id = :id',
        [':id' => $delCompanyInternal]) === 0
    && $count("SELECT COUNT(*) AS c FROM files
               WHERE owner_type = 'company' AND owner_id = :id",
        [':id' => $delCompanyInternal]) === 0
    && !is_file($base . '/storage/company/del-co.bin'));
check('company delete audited', $count(
    "SELECT COUNT(*) AS c FROM audit_log
     WHERE action = 'company.delete' AND outcome = 'ok'"
) >= 1);
[$status] = $apiCall($adminToken, $adminCsrf, 'company.delete', [
    'id' => $delCompanyId,
]);
check('deleting missing company 404', $status === 404);

// Empty company deletes cleanly.
[, $body] = $apiCall(
    $adminToken, $adminCsrf, 'company.create',
    $delCompanyInput('Empty Delete Co')
);
$emptyCompanyId = (string) $body['data']['id'];
[$status, $body] = $apiCall($adminToken, $adminCsrf, 'company.delete', [
    'id' => $emptyCompanyId,
]);
check('empty company deletes', $status === 200
    && ($body['data']['documents'] ?? null) === 0);
