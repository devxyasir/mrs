<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\BlindIndex;
use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\Kms;
use Mrs\Crypto\PublicId;
use PDO;

/**
 * Labour records (SPEC 1, 6, 7). Sensitive fields encrypted, searchable
 * fields blind-indexed, soft delete only, internal IDs never exposed.
 */
final class LabourService
{
    public function __construct(
        private PDO $db,
        private Kms $kms,
        private FieldCipher $fields,
        private BlindIndex $index,
        private Audit $audit,
        private ?string $storageDir = null,
    ) {
    }

    /**
     * @param array{full_name: string, country: string, passport: string,
     *              eid: ?string, site: string, contact1: string,
     *              contact2: ?string, company_id: string} $in
     *        validated input; company_id is the company public_id hex
     *        and must name an existing, non-archived company
     * @return string public_id hex
     */
    public function create(array $in, int $actorId, string $ip): string
    {
        $companyId = $this->requireCompanyId($in['company_id'] ?? null);
        $this->assertNoDuplicate($in['passport'], $in['eid'], null);
        $publicId = PublicId::generateHex();
        $now = date('Y-m-d H:i:s');
        $this->db->beginTransaction();
        try {
            $stmt = $this->db->prepare(
                'INSERT INTO labour
                 (public_id, company_id, full_name_enc, name_full_idx,
                  country_enc, country_idx, passport_enc, passport_idx,
                  eid_enc, eid_idx, site_enc, site_idx, contact1_enc,
                  contact1_idx, contact2_enc, contact2_idx, key_version,
                  created_by, created_at, updated_at, deleted_at)
                 VALUES (:pid, :company, :name, :name_idx, :country,
                         :country_idx, :passport, :passport_idx, :eid,
                         :eid_idx, :site, :site_idx, :contact_one,
                         :contact_one_idx, :contact_two, :contact_two_idx,
                         :kv, :actor, :now_a, :now_b, NULL)'
            );
            $this->bindRow($stmt, $publicId, $in);
            $stmt->bindValue(':company', $companyId, PDO::PARAM_INT);
            $stmt->bindValue(':kv', $this->kms->currentVersion(), PDO::PARAM_INT);
            $stmt->bindValue(':actor', $actorId, PDO::PARAM_INT);
            $stmt->bindValue(':now_a', $now);
            $stmt->bindValue(':now_b', $now);
            $stmt->execute();
            $id = (int) $this->db->lastInsertId();
            $this->replaceTokens($id, $in['full_name']);
            $this->db->commit();
        } catch (\Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
        $this->audit->log($actorId, 'labour.create', 'labour', $publicId, $ip, 'ok');
        return $publicId;
    }

    /** @return array<string, mixed>|null decrypted record */
    public function get(
        string $publicIdHex,
        bool $includeArchived = false,
        bool $withCounts = false
    ): ?array
    {
        $row = $this->findRow($publicIdHex);
        if ($row === null
            || (!$includeArchived && $row['deleted_at'] !== null)) {
            return null;
        }
        $record = $this->decryptRow($row);
        if (!$withCounts) {
            return $record;
        }
        $record['payment_count'] = $this->countRows(
            'SELECT COUNT(*) AS c FROM payments WHERE labour_id = :id',
            (int) $row['id']
        );
        $record['document_count'] = $this->countRows(
            "SELECT COUNT(*) AS c FROM files
             WHERE owner_type = 'labour' AND owner_id = :id
               AND deleted_at IS NULL",
            (int) $row['id']
        );
        return $record;
    }

    private function countRows(string $sql, int $id): int
    {
        $stmt = $this->db->prepare($sql);
        $stmt->execute([':id' => $id]);
        return (int) $stmt->fetch()['c'];
    }

    /**
     * Permanent delete (admin + re-auth enforced by dispatcher):
     * labour row, name tokens, all payments, his documents and
     * payment proof files (rows + stored encrypted files). Works
     * for active and archived labour. Audit entry remains.
     * @return array{payments: int, documents: int}|null null = not found
     */
    public function delete(
        string $publicIdHex,
        int $actorId,
        string $ip
    ): ?array {
        $row = $this->findRow($publicIdHex);
        if ($row === null) {
            return null;
        }
        $labourId = (int) $row['id'];
        // Collect stored file paths first: his documents, plus proof
        // files attached to his payments (owner payment or referenced
        // by proof_file_id).
        $paths = [];
        $fileStmt = $this->db->prepare(
            "SELECT DISTINCT f.rel_path FROM files f
             LEFT JOIN payments p ON p.id = f.owner_id
                 AND f.owner_type = 'payment'
             WHERE (f.owner_type = 'labour' AND f.owner_id = :lid_a)
                OR (f.owner_type = 'payment' AND p.labour_id = :lid_b)
                OR f.id IN (SELECT proof_file_id FROM payments
                            WHERE labour_id = :lid_c
                              AND proof_file_id IS NOT NULL)"
        );
        $fileStmt->execute([
            ':lid_a' => $labourId, ':lid_b' => $labourId,
            ':lid_c' => $labourId,
        ]);
        foreach ($fileStmt->fetchAll() as $file) {
            $paths[] = (string) $file['rel_path'];
        }
        $payments = $this->countRows(
            'SELECT COUNT(*) AS c FROM payments WHERE labour_id = :id',
            $labourId
        );
        $documents = $this->countRows(
            "SELECT COUNT(*) AS c FROM files
             WHERE owner_type = 'labour' AND owner_id = :id
               AND deleted_at IS NULL",
            $labourId
        );
        $this->db->beginTransaction();
        try {
            $delFiles = $this->db->prepare(
                "DELETE FROM files
                 WHERE (owner_type = 'labour' AND owner_id = :lid_a)
                    OR (owner_type = 'payment' AND owner_id IN
                        (SELECT id FROM payments
                         WHERE labour_id = :lid_b))
                    OR id IN (SELECT proof_file_id FROM payments
                              WHERE labour_id = :lid_c
                                AND proof_file_id IS NOT NULL)"
            );
            $delFiles->execute([
                ':lid_a' => $labourId, ':lid_b' => $labourId,
                ':lid_c' => $labourId,
            ]);
            $delPayments = $this->db->prepare(
                'DELETE FROM payments WHERE labour_id = :id'
            );
            $delPayments->execute([':id' => $labourId]);
            $delTokens = $this->db->prepare(
                'DELETE FROM labour_name_tokens WHERE labour_id = :id'
            );
            $delTokens->execute([':id' => $labourId]);
            $delLabour = $this->db->prepare(
                'DELETE FROM labour WHERE id = :id'
            );
            $delLabour->execute([':id' => $labourId]);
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
            $actorId, 'labour.delete', 'labour', $publicIdHex, $ip, 'ok'
        );
        return ['payments' => $payments, 'documents' => $documents];
    }

    /** Internal row lookup for file ownership checks. */
    public function internalId(string $publicIdHex): ?int
    {
        $row = $this->findRow($publicIdHex);
        return $row === null || $row['deleted_at'] !== null
            ? null : (int) $row['id'];
    }

    /**
     * @param array{full_name: string, country: string, passport: string,
     *              eid: ?string, site: string, contact1: string,
     *              contact2: ?string, company_id: string} $in
     *        company_id (company public_id hex) is required on every
     *        edit, which also assigns pre-multi-company labour that
     *        has no company yet
     */
    public function update(
        string $publicIdHex,
        array $in,
        int $actorId,
        string $ip
    ): bool {
        $row = $this->findRow($publicIdHex);
        if ($row === null || $row['deleted_at'] !== null) {
            return false;
        }
        $companyId = $this->requireCompanyId($in['company_id'] ?? null);
        $this->assertNoDuplicate($in['passport'], $in['eid'], (int) $row['id']);
        $this->db->beginTransaction();
        try {
            $stmt = $this->db->prepare(
                'UPDATE labour SET company_id = :company,
                    full_name_enc = :name,
                    name_full_idx = :name_idx, country_enc = :country,
                    country_idx = :country_idx, passport_enc = :passport,
                    passport_idx = :passport_idx, eid_enc = :eid,
                    eid_idx = :eid_idx, site_enc = :site,
                    site_idx = :site_idx, contact1_enc = :contact_one,
                    contact1_idx = :contact_one_idx,
                    contact2_enc = :contact_two,
                    contact2_idx = :contact_two_idx, key_version = :kv,
                    updated_at = :now
                 WHERE id = :id'
            );
            $this->bindRow($stmt, $publicIdHex, $in, false);
            $stmt->bindValue(':company', $companyId, PDO::PARAM_INT);
            $stmt->bindValue(':kv', $this->kms->currentVersion(), PDO::PARAM_INT);
            $stmt->bindValue(':now', date('Y-m-d H:i:s'));
            $stmt->bindValue(':id', (int) $row['id'], PDO::PARAM_INT);
            $stmt->execute();
            $this->replaceTokens((int) $row['id'], $in['full_name']);
            $this->db->commit();
        } catch (\Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
        $this->audit->log($actorId, 'labour.update', 'labour', $publicIdHex, $ip, 'ok');
        return true;
    }

    public function archive(string $publicIdHex, int $actorId, string $ip): bool
    {
        $row = $this->findRow($publicIdHex);
        if ($row === null || $row['deleted_at'] !== null) {
            return false;
        }
        $stmt = $this->db->prepare(
            'UPDATE labour SET deleted_at = :now_a, updated_at = :now_b
             WHERE id = :id'
        );
        $now = date('Y-m-d H:i:s');
        $stmt->bindValue(':now_a', $now);
        $stmt->bindValue(':now_b', $now);
        $stmt->bindValue(':id', (int) $row['id'], PDO::PARAM_INT);
        $stmt->execute();
        $this->audit->log($actorId, 'labour.archive', 'labour', $publicIdHex, $ip, 'ok');
        return true;
    }

    /**
     * Paginated list, exact country/site filters via blind index and
     * an optional company filter (company public_id hex; unknown or
     * archived matches nothing). One fixed literal query: sentinel
     * flags switch each filter off, values are only ever bound.
     * @return array{total: int, page: int, items: list<array<string, mixed>>}
     */
    public function list(
        ?string $country,
        ?string $site,
        int $page,
        ?string $companyId = null
    ): array {
        $page = max(1, $page);
        $perPage = 25;
        $companyInternal = CompanyService::filterInternalId(
            $this->db, $companyId
        );
        $count = $this->db->prepare(
            'SELECT COUNT(*) AS c FROM labour
             WHERE deleted_at IS NULL
               AND (:country_flag = 0 OR country_idx = :country_idx)
               AND (:site_flag = 0 OR site_idx = :site_idx)
               AND (:company_flag = 0 OR company_id = :company_id)'
        );
        $stmt = $this->db->prepare(
            'SELECT l.*, c.public_id AS company_public_id,
                    c.name_enc AS company_name_enc,
                    c.key_version AS company_key_version
             FROM labour l LEFT JOIN company c ON c.id = l.company_id
             WHERE l.deleted_at IS NULL
               AND (:country_flag = 0 OR l.country_idx = :country_idx)
               AND (:site_flag = 0 OR l.site_idx = :site_idx)
               AND (:company_flag = 0 OR l.company_id = :company_id)
             ORDER BY l.created_at DESC, l.id DESC
             LIMIT :limit OFFSET :offset'
        );
        foreach ([$count, $stmt] as $query) {
            $query->bindValue(
                ':country_flag', $country !== null ? 1 : 0, PDO::PARAM_INT
            );
            Db::bindBlob($query, ':country_idx', $country !== null
                ? $this->index->indexText($country) : '');
            $query->bindValue(
                ':site_flag', $site !== null ? 1 : 0, PDO::PARAM_INT
            );
            Db::bindBlob($query, ':site_idx', $site !== null
                ? $this->index->indexText($site) : '');
            $query->bindValue(
                ':company_flag', $companyInternal !== null ? 1 : 0,
                PDO::PARAM_INT
            );
            $query->bindValue(
                ':company_id', $companyInternal ?? 0, PDO::PARAM_INT
            );
        }
        $count->execute();
        $total = (int) $count->fetch()['c'];
        $stmt->bindValue(':limit', $perPage, PDO::PARAM_INT);
        $stmt->bindValue(':offset', ($page - 1) * $perPage, PDO::PARAM_INT);
        $stmt->execute();
        $items = [];
        foreach ($stmt->fetchAll() as $row) {
            $items[] = $this->decryptRow($row);
        }
        return ['total' => $total, 'page' => $page, 'items' => $items];
    }

    /**
     * Exact search: mode id|name|words|contact (v1.1), optionally
     * scoped to one company (public_id hex).
     * @return list<array<string, mixed>>
     */
    public function search(
        string $mode,
        string $term,
        ?string $companyId = null
    ): array {
        $companyInternal = CompanyService::filterInternalId(
            $this->db, $companyId
        );
        if ($mode === 'id') {
            $idx = $this->index->indexId($term);
            $stmt = $this->db->prepare(
                'SELECT l.*, c.public_id AS company_public_id,
                        c.name_enc AS company_name_enc,
                        c.key_version AS company_key_version
                 FROM labour l LEFT JOIN company c ON c.id = l.company_id
                 WHERE l.deleted_at IS NULL
                   AND (l.passport_idx = :idx_a OR l.eid_idx = :idx_b)'
            );
            Db::bindBlob($stmt, ':idx_a', $idx);
            Db::bindBlob($stmt, ':idx_b', $idx);
            $stmt->execute();
            $rows = $stmt->fetchAll();
        } elseif ($mode === 'contact') {
            $idx = $this->index->indexPhone($term);
            $stmt = $this->db->prepare(
                'SELECT l.*, c.public_id AS company_public_id,
                        c.name_enc AS company_name_enc,
                        c.key_version AS company_key_version
                 FROM labour l LEFT JOIN company c ON c.id = l.company_id
                 WHERE l.deleted_at IS NULL
                   AND (l.contact1_idx = :idx_a
                        OR l.contact2_idx = :idx_b)'
            );
            Db::bindBlob($stmt, ':idx_a', $idx);
            Db::bindBlob($stmt, ':idx_b', $idx);
            $stmt->execute();
            $rows = $stmt->fetchAll();
        } elseif ($mode === 'name') {
            $stmt = $this->db->prepare(
                'SELECT l.*, c.public_id AS company_public_id,
                        c.name_enc AS company_name_enc,
                        c.key_version AS company_key_version
                 FROM labour l LEFT JOIN company c ON c.id = l.company_id
                 WHERE l.deleted_at IS NULL AND l.name_full_idx = :idx'
            );
            Db::bindBlob($stmt, ':idx', $this->index->indexText($term));
            $stmt->execute();
            $rows = $stmt->fetchAll();
        } elseif ($mode === 'words') {
            $words = array_filter(explode(
                ' ',
                BlindIndex::normalizeText($term)
            ));
            if ($words === []) {
                return [];
            }
            // Every word must match a whole-word token (AND semantics).
            $ids = null;
            foreach ($words as $word) {
                $stmt = $this->db->prepare(
                    'SELECT labour_id FROM labour_name_tokens
                     WHERE token_idx = :idx'
                );
                Db::bindBlob($stmt, ':idx', $this->index->indexText($word));
                $stmt->execute();
                $found = array_map(
                    static fn (array $r): int => (int) $r['labour_id'],
                    $stmt->fetchAll()
                );
                $ids = $ids === null ? $found : array_intersect($ids, $found);
                if ($ids === []) {
                    return [];
                }
            }
            $rows = [];
            foreach ($ids ?? [] as $id) {
                $stmt = $this->db->prepare(
                    'SELECT l.*, c.public_id AS company_public_id,
                            c.name_enc AS company_name_enc,
                            c.key_version AS company_key_version
                     FROM labour l
                     LEFT JOIN company c ON c.id = l.company_id
                     WHERE l.id = :id AND l.deleted_at IS NULL'
                );
                $stmt->execute([':id' => $id]);
                $row = $stmt->fetch();
                if (is_array($row)) {
                    $rows[] = $row;
                }
            }
        } else {
            throw new DomainException('E_VALIDATION');
        }
        if ($companyInternal !== null) {
            $rows = array_values(array_filter(
                $rows,
                static fn (array $row): bool =>
                    ($row['company_id'] ?? null) !== null
                    && (int) $row['company_id'] === $companyInternal
            ));
        }
        return array_map(fn (array $row): array => $this->decryptRow($row), $rows);
    }

    /**
     * Company assignment is mandatory: the public_id hex must name an
     * existing, non-archived company.
     */
    private function requireCompanyId(?string $companyPublicId): int
    {
        $resolved = CompanyService::resolve($this->db, $companyPublicId);
        if ($resolved === null) {
            throw new DomainException('E_VALIDATION');
        }
        return $resolved['id'];
    }

    private function assertNoDuplicate(
        string $passport,
        ?string $eid,
        ?int $excludeId
    ): void {
        $queries = [
            $this->db->prepare(
                'SELECT id, deleted_at FROM labour WHERE passport_idx = :idx'
            ),
        ];
        $indexes = [$this->index->indexId($passport)];
        if ($eid !== null) {
            $queries[] = $this->db->prepare(
                'SELECT id, deleted_at FROM labour WHERE eid_idx = :idx'
            );
            $indexes[] = $this->index->indexId($eid);
        }
        foreach ($queries as $i => $stmt) {
            Db::bindBlob($stmt, ':idx', $indexes[$i]);
            $stmt->execute();
            $row = $stmt->fetch();
            if (is_array($row) && (int) $row['id'] !== $excludeId) {
                // Archived duplicates also block (unique index, SPEC 6);
                // restoring an archived person is an owner decision
                // (OPEN-DECISIONS #12), never a silent duplicate.
                throw new DomainException('E_VALIDATION');
            }
        }
    }

    /** @param array<string, mixed> $in */
    private function bindRow(
        \PDOStatement $stmt,
        string $publicId,
        array $in,
        bool $withPublicId = true
    ): void {
        $enc = fn (string $column, string $value): string =>
            $this->fields->encrypt(
                $value,
                FieldCipher::aad('labour', $column, $publicId)
            );
        if ($withPublicId) {
            Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($publicId));
        }
        Db::bindBlob($stmt, ':name', $enc('full_name_enc', $in['full_name']));
        Db::bindBlob($stmt, ':name_idx', $this->index->indexText($in['full_name']));
        Db::bindBlob($stmt, ':country', $enc('country_enc', $in['country']));
        Db::bindBlob($stmt, ':country_idx', $this->index->indexText($in['country']));
        Db::bindBlob($stmt, ':passport', $enc('passport_enc', $in['passport']));
        Db::bindBlob($stmt, ':passport_idx', $this->index->indexId($in['passport']));
        Db::bindBlob(
            $stmt, ':eid',
            $in['eid'] === null ? null : $enc('eid_enc', $in['eid'])
        );
        Db::bindBlob(
            $stmt, ':eid_idx',
            $in['eid'] === null ? null : $this->index->indexId($in['eid'])
        );
        Db::bindBlob($stmt, ':site', $enc('site_enc', $in['site']));
        Db::bindBlob($stmt, ':site_idx', $this->index->indexText($in['site']));
        $contact1 = $in['contact1'] ?? null;
        $contact2 = $in['contact2'] ?? null;
        Db::bindBlob($stmt, ':contact_one',
            $contact1 === null ? null : $enc('contact1_enc', $contact1));
        Db::bindBlob($stmt, ':contact_one_idx',
            $contact1 === null ? null : $this->index->indexPhone($contact1));
        Db::bindBlob($stmt, ':contact_two',
            $contact2 === null ? null : $enc('contact2_enc', $contact2));
        Db::bindBlob($stmt, ':contact_two_idx',
            $contact2 === null ? null : $this->index->indexPhone($contact2));
    }

    private function replaceTokens(int $labourId, string $fullName): void
    {
        $delete = $this->db->prepare(
            'DELETE FROM labour_name_tokens WHERE labour_id = :id'
        );
        $delete->execute([':id' => $labourId]);
        $insert = $this->db->prepare(
            'INSERT INTO labour_name_tokens (labour_id, token_idx)
             VALUES (:id, :idx)'
        );
        foreach ($this->index->nameTokenIndexes($fullName) as $idx) {
            $insert->bindValue(':id', $labourId, PDO::PARAM_INT);
            Db::bindBlob($insert, ':idx', $idx);
            $insert->execute();
        }
    }

    /** @return array<string, mixed>|null */
    private function findRow(string $publicIdHex): ?array
    {
        if (!PublicId::isValidHex($publicIdHex)) {
            return null;
        }
        $stmt = $this->db->prepare(
            'SELECT l.*, c.public_id AS company_public_id,
                    c.name_enc AS company_name_enc,
                    c.key_version AS company_key_version
             FROM labour l LEFT JOIN company c ON c.id = l.company_id
             WHERE l.public_id = :pid'
        );
        Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($publicIdHex));
        $stmt->execute();
        $row = $stmt->fetch();
        return is_array($row) ? $row : null;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function decryptRow(array $row): array
    {
        $publicId = PublicId::binaryToHex((string) $row['public_id']);
        $kv = (int) $row['key_version'];
        $dec = fn (string $column): ?string => ($row[$column] ?? null) === null
            ? null
            : $this->fields->decrypt(
                (string) $row[$column],
                FieldCipher::aad('labour', $column, $publicId),
                $kv
            );
        $companyPublicId = ($row['company_public_id'] ?? null) !== null
            ? PublicId::binaryToHex((string) $row['company_public_id'])
            : null;
        return [
            'id' => $publicId,
            'company_id' => $companyPublicId,
            'company_name' => $companyPublicId === null ? null
                : $this->fields->decrypt(
                    (string) $row['company_name_enc'],
                    FieldCipher::aad(
                        'company', 'name_enc', $companyPublicId
                    ),
                    (int) $row['company_key_version']
                ),
            'full_name' => $dec('full_name_enc'),
            'country' => $dec('country_enc'),
            'passport' => $dec('passport_enc'),
            'eid' => $dec('eid_enc'),
            'site' => $dec('site_enc'),
            'contact1' => $dec('contact1_enc'),
            'contact2' => $dec('contact2_enc'),
            'created_at' => (string) $row['created_at'],
            'updated_at' => (string) $row['updated_at'],
            'archived' => $row['deleted_at'] !== null,
        ];
    }
}
