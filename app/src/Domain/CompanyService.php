<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\CryptoException;
use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\Kms;
use Mrs\Crypto\PublicId;
use PDO;

/**
 * Companies (multi-company update). Each company has its own public_id;
 * encrypted fields are bound to it via AAD. The pre-multi-company
 * single row (id 1) keeps the fixed legacy public_id 000...01 so its
 * existing ciphertext still decrypts; the schema upgrade backfills
 * exactly that value. New companies get random public_ids. Archived
 * companies are hidden from list/get and cannot take new labour or
 * documents.
 */
final class CompanyService
{
    public const LEGACY_PUBLIC_ID = '00000000000000000000000000000001';

    public function __construct(
        private PDO $db,
        private Kms $kms,
        private FieldCipher $fields,
        private Audit $audit,
        private ?string $storageDir = null,
    ) {
    }

    /**
     * Resolve a company public_id hex to its internal id (non-archived
     * only). With $legacyFirst, null / '1' (the pre-multi-company
     * owner reference) maps to the first non-archived company, or to
     * internal id 1 when no company exists yet, so legacy company
     * documents uploaded before company info was saved still land on
     * the first company once it is created.
     * @return array{id: int, public_id: ?string}|null
     */
    public static function resolve(
        PDO $db,
        ?string $publicHex,
        bool $legacyFirst = false
    ): ?array {
        if ($publicHex !== null && PublicId::isValidHex($publicHex)) {
            $stmt = $db->prepare(
                'SELECT id, public_id FROM company
                 WHERE public_id = :pid AND archived_at IS NULL'
            );
            Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($publicHex));
            $stmt->execute();
            $row = $stmt->fetch();
            return is_array($row)
                ? ['id' => (int) $row['id'], 'public_id' => $publicHex]
                : null;
        }
        if ($legacyFirst && ($publicHex === null || $publicHex === '1')) {
            $stmt = $db->prepare(
                'SELECT id, public_id FROM company
                 WHERE archived_at IS NULL ORDER BY id ASC LIMIT 1'
            );
            $stmt->execute();
            $row = $stmt->fetch();
            if (is_array($row)) {
                return [
                    'id' => (int) $row['id'],
                    'public_id' => PublicId::binaryToHex(
                        (string) $row['public_id']
                    ),
                ];
            }
            return ['id' => 1, 'public_id' => null];
        }
        return null;
    }

    /**
     * Internal id for a list/search/finance/dashboard company filter:
     * null = no filter, -1 = filter given but unknown/archived
     * (matches nothing, leaks nothing).
     */
    public static function filterInternalId(PDO $db, ?string $publicHex): ?int
    {
        if ($publicHex === null) {
            return null;
        }
        $resolved = self::resolve($db, $publicHex);
        return $resolved === null ? -1 : $resolved['id'];
    }

    /**
     * Per-company aggregates for every non-archived company, in id
     * order: active labour count, total paid (posted, not deleted,
     * including payments to since-archived labour) and document
     * count. Amounts are encrypted, so totals decrypt in PHP.
     * @return list<array{id: string, name: string, labour_count: int,
     *                    total_paid_fils: int, total_paid_aed: string,
     *                    document_count: int}>
     */
    public static function breakdown(PDO $db, FieldCipher $fields): array
    {
        $stmt = $db->prepare(
            'SELECT * FROM company WHERE archived_at IS NULL ORDER BY id ASC'
        );
        $stmt->execute();
        $companies = $stmt->fetchAll();

        $labourCounts = [];
        $countStmt = $db->prepare(
            'SELECT company_id, COUNT(*) AS c FROM labour
             WHERE deleted_at IS NULL AND company_id IS NOT NULL
             GROUP BY company_id'
        );
        $countStmt->execute();
        foreach ($countStmt->fetchAll() as $row) {
            $labourCounts[(int) $row['company_id']] = (int) $row['c'];
        }

        $totalLabourCounts = [];
        $totalStmt = $db->prepare(
            'SELECT company_id, COUNT(*) AS c FROM labour
             WHERE company_id IS NOT NULL GROUP BY company_id'
        );
        $totalStmt->execute();
        foreach ($totalStmt->fetchAll() as $row) {
            $totalLabourCounts[(int) $row['company_id']] = (int) $row['c'];
        }

        $docCounts = [];
        $docStmt = $db->prepare(
            'SELECT owner_id, COUNT(*) AS c FROM files
             WHERE owner_type = :ot AND deleted_at IS NULL
             GROUP BY owner_id'
        );
        $docStmt->execute([':ot' => 'company']);
        foreach ($docStmt->fetchAll() as $row) {
            $docCounts[(int) $row['owner_id']] = (int) $row['c'];
        }

        $paidTotals = [];
        $payStmt = $db->prepare(
            'SELECT p.public_id, p.amount_fils_enc, p.key_version,
                    l.company_id AS labour_company_id
             FROM payments p JOIN labour l ON l.id = p.labour_id
             WHERE p.status = :status AND p.deleted_at IS NULL
               AND l.company_id IS NOT NULL'
        );
        $payStmt->execute([':status' => 'posted']);
        foreach ($payStmt->fetchAll() as $row) {
            $paymentId = PublicId::binaryToHex((string) $row['public_id']);
            $amount = (int) $fields->decrypt(
                (string) $row['amount_fils_enc'],
                FieldCipher::aad('payments', 'amount_fils_enc', $paymentId),
                (int) $row['key_version']
            );
            $companyId = (int) $row['labour_company_id'];
            $paidTotals[$companyId] =
                ($paidTotals[$companyId] ?? 0) + $amount;
        }

        $out = [];
        foreach ($companies as $row) {
            $publicId = PublicId::binaryToHex((string) $row['public_id']);
            $internalId = (int) $row['id'];
            $total = $paidTotals[$internalId] ?? 0;
            $out[] = [
                'id' => $publicId,
                'name' => $fields->decrypt(
                    (string) $row['name_enc'],
                    FieldCipher::aad('company', 'name_enc', $publicId),
                    (int) $row['key_version']
                ),
                'labour_count' => $labourCounts[$internalId] ?? 0,
                'total_labour_count' =>
                    $totalLabourCounts[$internalId] ?? 0,
                'total_paid_fils' => $total,
                'total_paid_aed' => PaymentService::formatAed($total),
                'document_count' => $docCounts[$internalId] ?? 0,
            ];
        }
        return $out;
    }

    /**
     * All non-archived companies with details + aggregates.
     * @return list<array<string, mixed>>
     */
    public function list(): array
    {
        $aggregates = [];
        foreach (self::breakdown($this->db, $this->fields) as $entry) {
            $aggregates[$entry['id']] = $entry;
        }
        $stmt = $this->db->prepare(
            'SELECT * FROM company WHERE archived_at IS NULL ORDER BY id ASC'
        );
        $stmt->execute();
        $out = [];
        foreach ($stmt->fetchAll() as $row) {
            $publicId = PublicId::binaryToHex((string) $row['public_id']);
            $out[] = $this->present($row, $aggregates[$publicId] ?? null);
        }
        return $out;
    }

    /**
     * One company. No id = first non-archived company, or an all-null
     * object when none exists yet (pre-multi-company behaviour).
     * Unknown/archived id returns null (handler: E_NOT_FOUND).
     * @return array<string, mixed>|null
     */
    public function get(?string $publicHex = null): ?array
    {
        if ($publicHex !== null) {
            $resolved = self::resolve($this->db, $publicHex);
            if ($resolved === null) {
                return null;
            }
            $row = $this->findRow($resolved['id']);
            return $row === null ? null : $this->presentWithAggregates($row);
        }
        $stmt = $this->db->prepare(
            'SELECT * FROM company WHERE archived_at IS NULL
             ORDER BY id ASC LIMIT 1'
        );
        $stmt->execute();
        $row = $stmt->fetch();
        if (!is_array($row)) {
            return [
                'id' => null, 'name' => null, 'owner_name' => null,
                'phone' => null, 'address' => null, 'licence_no' => null,
                'email' => null, 'labour_count' => 0,
                'total_labour_count' => 0,
                'total_paid_fils' => 0, 'total_paid_aed' => '0.00',
                'document_count' => 0,
            ];
        }
        return $this->presentWithAggregates($row);
    }

    /**
     * @param array{name: string, owner_name: string, phone: ?string,
     *              address: ?string, licence_no: ?string,
     *              email: ?string} $in
     * @return string new company public_id hex
     */
    public function create(array $in, int $actorId, string $ip): string
    {
        $publicId = PublicId::generateHex();
        $now = date('Y-m-d H:i:s');
        $stmt = $this->db->prepare(
            'INSERT INTO company
             (public_id, name_enc, owner_name_enc, extra_enc, key_version,
              created_at, updated_at, archived_at)
             VALUES (:pid, :name, :owner, :extra, :kv, :now_a, :now_b, NULL)'
        );
        Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($publicId));
        $this->bindFields($stmt, $in, $publicId);
        $stmt->bindValue(':now_a', $now);
        $stmt->bindValue(':now_b', $now);
        $stmt->execute();
        $this->audit->log(
            $actorId, 'company.create', 'company', $publicId, $ip, 'ok'
        );
        return $publicId;
    }

    /**
     * Update one company. No id = first non-archived company, creating
     * it when none exists (pre-multi-company behaviour).
     * @param array{name: string, owner_name: string, phone: ?string,
     *              address: ?string, licence_no: ?string,
     *              email: ?string} $in
     * @return string company public_id hex
     */
    public function update(
        ?string $publicHex,
        array $in,
        int $actorId,
        string $ip
    ): string {
        if ($publicHex !== null) {
            $resolved = self::resolve($this->db, $publicHex);
            if ($resolved === null) {
                throw new DomainException('E_NOT_FOUND');
            }
            $internalId = $resolved['id'];
            $publicId = (string) $resolved['public_id'];
        } else {
            $stmt = $this->db->prepare(
                'SELECT id, public_id FROM company
                 WHERE archived_at IS NULL ORDER BY id ASC LIMIT 1'
            );
            $stmt->execute();
            $row = $stmt->fetch();
            if (!is_array($row)) {
                return $this->create($in, $actorId, $ip);
            }
            $internalId = (int) $row['id'];
            $publicId = PublicId::binaryToHex((string) $row['public_id']);
        }
        $stmt = $this->db->prepare(
            'UPDATE company SET name_enc = :name,
                owner_name_enc = :owner, extra_enc = :extra,
                key_version = :kv, updated_at = :now
             WHERE id = :id AND archived_at IS NULL'
        );
        $this->bindFields($stmt, $in, $publicId);
        $stmt->bindValue(':now', date('Y-m-d H:i:s'));
        $stmt->bindValue(':id', $internalId, PDO::PARAM_INT);
        $stmt->execute();
        if ($stmt->rowCount() !== 1) {
            throw new DomainException('E_NOT_FOUND');
        }
        $this->audit->log(
            $actorId, 'company.update', 'company', $publicId, $ip, 'ok'
        );
        return $publicId;
    }

    /**
     * Archive a company. Rejected while it still has active labour or
     * non-deleted documents, so records never lose their company.
     */
    public function archive(string $publicHex, int $actorId, string $ip): void
    {
        $resolved = self::resolve($this->db, $publicHex);
        if ($resolved === null) {
            throw new DomainException('E_NOT_FOUND');
        }
        $labour = $this->db->prepare(
            'SELECT COUNT(*) AS c FROM labour
             WHERE company_id = :cid AND deleted_at IS NULL'
        );
        $labour->execute([':cid' => $resolved['id']]);
        $docs = $this->db->prepare(
            'SELECT COUNT(*) AS c FROM files
             WHERE owner_type = :ot AND owner_id = :oid
               AND deleted_at IS NULL'
        );
        $docs->execute([':ot' => 'company', ':oid' => $resolved['id']]);
        if ((int) $labour->fetch()['c'] > 0
            || (int) $docs->fetch()['c'] > 0) {
            throw new DomainException('E_VALIDATION');
        }
        $now = date('Y-m-d H:i:s');
        $stmt = $this->db->prepare(
            'UPDATE company SET archived_at = :now_a, updated_at = :now_b
             WHERE id = :id AND archived_at IS NULL'
        );
        $stmt->bindValue(':now_a', $now);
        $stmt->bindValue(':now_b', $now);
        $stmt->bindValue(':id', $resolved['id'], PDO::PARAM_INT);
        $stmt->execute();
        if ($stmt->rowCount() !== 1) {
            throw new DomainException('E_NOT_FOUND');
        }
        $this->audit->log(
            $actorId, 'company.archive', 'company', $publicHex, $ip, 'ok'
        );
    }

    /**
     * Permanent delete (admin + re-auth enforced by dispatcher).
     * Blocked while ANY labour (active or archived) belongs to the
     * company: labour must be deleted or moved first, never silently
     * cascaded. Company documents are deleted with the company
     * (rows + stored files) after the confirm popup shows the count.
     * Works for active and archived companies.
     * @return array{documents: int} deleted counts
     */
    public function delete(
        string $publicHex,
        int $actorId,
        string $ip
    ): array {
        if (!PublicId::isValidHex($publicHex)) {
            throw new DomainException('E_NOT_FOUND');
        }
        $stmt = $this->db->prepare(
            'SELECT id FROM company WHERE public_id = :pid'
        );
        Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($publicHex));
        $stmt->execute();
        $row = $stmt->fetch();
        if (!is_array($row)) {
            throw new DomainException('E_NOT_FOUND');
        }
        $companyId = (int) $row['id'];
        $labour = $this->db->prepare(
            'SELECT COUNT(*) AS c FROM labour WHERE company_id = :cid'
        );
        $labour->execute([':cid' => $companyId]);
        if ((int) $labour->fetch()['c'] > 0) {
            throw new DomainException('E_VALIDATION');
        }
        $paths = [];
        $fileStmt = $this->db->prepare(
            "SELECT rel_path FROM files
             WHERE owner_type = 'company' AND owner_id = :oid"
        );
        $fileStmt->execute([':oid' => $companyId]);
        foreach ($fileStmt->fetchAll() as $file) {
            $paths[] = (string) $file['rel_path'];
        }
        $documents = count($paths);
        $this->db->beginTransaction();
        try {
            $delFiles = $this->db->prepare(
                "DELETE FROM files
                 WHERE owner_type = 'company' AND owner_id = :oid"
            );
            $delFiles->execute([':oid' => $companyId]);
            $delCompany = $this->db->prepare(
                'DELETE FROM company WHERE id = :id'
            );
            $delCompany->execute([':id' => $companyId]);
            $this->db->commit();
        } catch (\Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
        if ($this->storageDir !== null) {
            foreach ($paths as $relPath) {
                @unlink($this->storageDir . '/' . $relPath);
            }
        }
        $this->audit->log(
            $actorId, 'company.delete', 'company', $publicHex, $ip, 'ok'
        );
        return ['documents' => $documents];
    }

    /** @return array<string, mixed>|null */
    private function findRow(int $internalId): ?array
    {
        $stmt = $this->db->prepare(
            'SELECT * FROM company WHERE id = :id AND archived_at IS NULL'
        );
        $stmt->execute([':id' => $internalId]);
        $row = $stmt->fetch();
        return is_array($row) ? $row : null;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function presentWithAggregates(array $row): array
    {
        $publicId = PublicId::binaryToHex((string) $row['public_id']);
        foreach (self::breakdown($this->db, $this->fields) as $entry) {
            if ($entry['id'] === $publicId) {
                return $this->present($row, $entry);
            }
        }
        return $this->present($row, null);
    }

    /**
     * @param array<string, mixed> $row
     * @param array<string, mixed>|null $aggregates
     * @return array<string, mixed>
     */
    private function present(array $row, ?array $aggregates): array
    {
        $publicId = PublicId::binaryToHex((string) $row['public_id']);
        $kv = (int) $row['key_version'];
        $extra = [];
        if (($row['extra_enc'] ?? null) !== null) {
            $decoded = json_decode($this->fields->decrypt(
                (string) $row['extra_enc'],
                FieldCipher::aad('company', 'extra_enc', $publicId),
                $kv
            ), true);
            $extra = is_array($decoded) ? $decoded : [];
        }
        return [
            'id' => $publicId,
            'name' => $this->fields->decrypt(
                (string) $row['name_enc'],
                FieldCipher::aad('company', 'name_enc', $publicId),
                $kv
            ),
            'owner_name' => $this->decryptOwnerName($row, $publicId, $kv),
            'phone' => $extra['phone'] ?? null,
            'address' => $extra['address'] ?? null,
            'licence_no' => $extra['licence_no'] ?? null,
            'email' => $extra['email'] ?? null,
            'labour_count' => (int) ($aggregates['labour_count'] ?? 0),
            'total_labour_count' =>
                (int) ($aggregates['total_labour_count'] ?? 0),
            'total_paid_fils' => (int) ($aggregates['total_paid_fils'] ?? 0),
            'total_paid_aed' =>
                (string) ($aggregates['total_paid_aed'] ?? '0.00'),
            'document_count' => (int) ($aggregates['document_count'] ?? 0),
        ];
    }

    /**
     * Owner name, with fallback to the pre-rename AAD column name
     * ('owner_enc') so ciphertext written before the column naming
     * was made consistent (owner_name_enc everywhere) still decrypts.
     * @param array<string, mixed> $row
     */
    private function decryptOwnerName(array $row, string $publicId, int $kv): string
    {
        try {
            return $this->fields->decrypt(
                (string) $row['owner_name_enc'],
                FieldCipher::aad('company', 'owner_name_enc', $publicId),
                $kv
            );
        } catch (CryptoException) {
            return $this->fields->decrypt(
                (string) $row['owner_name_enc'],
                FieldCipher::aad('company', 'owner_enc', $publicId),
                $kv
            );
        }
    }

    /**
     * Bind encrypted company fields + key version. AAD is bound to
     * this company's own public_id.
     * @param array{name: string, owner_name: string, phone: ?string,
     *              address: ?string, licence_no: ?string,
     *              email: ?string} $in
     */
    private function bindFields(
        \PDOStatement $stmt,
        array $in,
        string $publicId
    ): void {
        $extra = (string) json_encode([
            'phone' => $in['phone'] ?? null,
            'address' => $in['address'] ?? null,
            'licence_no' => $in['licence_no'] ?? null,
            'email' => $in['email'] ?? null,
        ]);
        Db::bindBlob($stmt, ':name', $this->fields->encrypt(
            $in['name'],
            FieldCipher::aad('company', 'name_enc', $publicId)
        ));
        Db::bindBlob($stmt, ':owner', $this->fields->encrypt(
            (string) ($in['owner_name'] ?? ''),
            FieldCipher::aad('company', 'owner_name_enc', $publicId)
        ));
        Db::bindBlob($stmt, ':extra', $this->fields->encrypt(
            $extra,
            FieldCipher::aad('company', 'extra_enc', $publicId)
        ));
        $stmt->bindValue(
            ':kv', $this->kms->currentVersion(), PDO::PARAM_INT
        );
    }
}
