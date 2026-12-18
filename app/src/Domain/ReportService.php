<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\PublicId;
use Mrs\Security\ForbiddenException;
use PDO;

/**
 * Printable reports (print update): labour list, per-labour payment
 * statement, combined report grouped by company then labour, and a
 * single-company report. One call returns everything the print view
 * needs, decrypted server-side like every other handler.
 *
 * Role narrowing mirrors the existing matrix: payment data only for
 * admin/manager/accountant (viewer gets the labour list without any
 * payment figures), labour documents only for admin/manager/viewer
 * (accountant records payments but cannot view labour documents),
 * company documents only for admin/manager. Voided payments are
 * listed, marked, and excluded from every total; soft-deleted
 * payments never appear. Generation is audited.
 */
final class ReportService
{
    public const KINDS = ['labour_list', 'statement', 'combined', 'company'];
    private const MAX_LABOUR = 5000;
    private const MAX_PAYMENTS = 50000;
    private const FINANCE_ROLES = ['admin', 'manager', 'accountant'];
    private const LABOUR_DOC_ROLES = ['admin', 'manager', 'viewer'];
    private const COMPANY_DOC_ROLES = ['admin', 'manager'];

    public function __construct(
        private PDO $db,
        private FieldCipher $fields,
        private Audit $audit,
        private CompanyService $companies,
        private ?string $storageDir = null,
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function generate(
        string $kind,
        ?string $companyId,
        ?string $labourId,
        ?string $dateFrom,
        ?string $dateTo,
        string $role,
        int $actorId,
        string $ip
    ): array {
        if (!in_array($kind, self::KINDS, true)
            || ($dateFrom !== null && $dateTo !== null
                && $dateFrom > $dateTo)) {
            throw new DomainException('E_VALIDATION');
        }
        $includePayments = in_array($role, self::FINANCE_ROLES, true);
        if ($kind !== 'labour_list' && !$includePayments) {
            throw new ForbiddenException('E_FORBIDDEN');
        }
        $includeDocuments = in_array($role, self::LABOUR_DOC_ROLES, true);
        $includeCompanyDocuments = in_array(
            $role,
            self::COMPANY_DOC_ROLES,
            true
        );

        // Resolve scope. Unknown/archived company filter matches
        // nothing (same leak-free behaviour as the list filters);
        // an explicit company/statement target must exist.
        $companyInternal = CompanyService::filterInternalId(
            $this->db,
            $companyId
        );
        $companyInfo = null;
        if ($kind === 'company') {
            if ($companyId === null) {
                throw new DomainException('E_VALIDATION');
            }
            $companyInfo = $this->companies->get($companyId);
            if ($companyInfo === null) {
                throw new DomainException('E_NOT_FOUND');
            }
        } elseif ($companyId !== null && $companyInternal !== null
            && $companyInternal > 0) {
            $companyInfo = $this->companies->get($companyId);
        }

        $labourRows = $this->labourRows(
            $kind === 'statement' ? $labourId : null,
            $companyInternal
        );
        if ($kind === 'statement' && $labourRows === []) {
            throw new DomainException('E_NOT_FOUND');
        }
        $truncated = count($labourRows) > self::MAX_LABOUR;
        $labourRows = array_slice($labourRows, 0, self::MAX_LABOUR);

        $people = [];
        $internalIds = [];
        foreach ($labourRows as $row) {
            $person = $this->decryptLabour($row);
            $person['_internal_id'] = (int) $row['id'];
            $person['_company_internal_id'] = ($row['company_id'] ?? null)
                === null ? null : (int) $row['company_id'];
            $person['documents'] = [];
            $person['payments'] = [];
            $person['total_paid_fils'] = $includePayments ? 0 : null;
            $person['total_paid_aed'] = $includePayments ? '0.00' : null;
            $person['payment_count'] = $includePayments ? 0 : null;
            $person['voided_count'] = $includePayments ? 0 : null;
            $people[$person['id']] = $person;
            $internalIds[(int) $row['id']] = $person['id'];
        }

        if ($includeDocuments && $people !== []) {
            foreach ($this->labourDocuments(
                $kind === 'statement' ? $labourId : null,
                $companyInternal
            ) as $ownerInternal => $docs) {
                $publicId = $internalIds[$ownerInternal] ?? null;
                if ($publicId !== null) {
                    $people[$publicId]['documents'] = $docs;
                }
            }
        }
        foreach ($people as $publicId => $person) {
            $status = ['passport' => false, 'id' => false,
                'picture' => false];
            foreach ($person['documents'] as $doc) {
                if (array_key_exists($doc['doc_type'], $status)) {
                    // A record whose encrypted blob was deleted
                    // does not count as an uploaded document.
                    $status[$doc['doc_type']] =
                        $status[$doc['doc_type']]
                        || ($doc['file_available'] ?? true);
                }
            }
            $people[$publicId]['document_status'] = $includeDocuments
                ? $status : null;
        }

        $paymentCount = 0;
        $voidedCount = 0;
        $grandTotal = 0;
        if ($includePayments && $people !== []) {
            $payments = $this->payments(
                $kind === 'statement' ? $labourId : null,
                $companyInternal,
                $dateFrom,
                $dateTo
            );
            $truncated = $truncated
                || count($payments) > self::MAX_PAYMENTS;
            $payments = array_slice($payments, 0, self::MAX_PAYMENTS);
            foreach ($payments as $payment) {
                $publicId = $internalIds[$payment['_labour_internal_id']]
                    ?? null;
                if ($publicId === null) {
                    continue;
                }
                unset($payment['_labour_internal_id']);
                $people[$publicId]['payments'][] = $payment;
                if ($payment['status'] === 'posted') {
                    $people[$publicId]['total_paid_fils']
                        += $payment['amount_fils'];
                    $people[$publicId]['payment_count']++;
                    $paymentCount++;
                    $grandTotal += $payment['amount_fils'];
                } else {
                    $people[$publicId]['voided_count']++;
                    $voidedCount++;
                }
            }
            foreach ($people as $publicId => $person) {
                $people[$publicId]['total_paid_aed'] =
                    PaymentService::formatAed(
                        (int) $person['total_paid_fils']
                    );
            }
        }

        // Group by company (name order), labour by name inside.
        $companyByInternal = [];
        foreach ($this->companies->list() as $company) {
            $resolved = CompanyService::resolve($this->db, $company['id']);
            if ($resolved !== null) {
                $companyByInternal[$resolved['id']] = $company;
            }
        }
        $groups = [];
        foreach ($people as $person) {
            $key = $person['_company_internal_id'] === null
                ? 'none' : (string) $person['_company_internal_id'];
            $groups[$key] ??= [
                'company' => $person['_company_internal_id'] === null
                    ? null
                    : ($companyByInternal[$person['_company_internal_id']]
                        ?? null),
                'documents' => [],
                'labour' => [],
                'labour_count' => 0,
                'payment_count' => $includePayments ? 0 : null,
                'voided_count' => $includePayments ? 0 : null,
                'subtotal_fils' => $includePayments ? 0 : null,
                'subtotal_aed' => $includePayments ? '0.00' : null,
            ];
            unset(
                $person['_internal_id'],
                $person['_company_internal_id']
            );
            $groups[$key]['labour'][] = $person;
        }
        // A company report for a company with no labour still prints
        // its header, info and documents.
        if ($kind === 'company' && $groups === []
            && $companyInfo !== null) {
            $groups['only'] = [
                'company' => $companyInfo,
                'documents' => [],
                'labour' => [],
                'labour_count' => 0,
                'payment_count' => 0,
                'voided_count' => 0,
                'subtotal_fils' => 0,
                'subtotal_aed' => '0.00',
            ];
        }
        foreach ($groups as $key => $group) {
            $labour = $group['labour'];
            usort($labour, static fn (array $a, array $b): int =>
                strcasecmp((string) $a['full_name'], (string) $b['full_name']));
            $groups[$key]['labour'] = $labour;
            $groups[$key]['labour_count'] = count($labour);
            if ($includePayments) {
                $subtotal = 0;
                $posted = 0;
                $voided = 0;
                foreach ($labour as $person) {
                    $subtotal += (int) $person['total_paid_fils'];
                    $posted += (int) $person['payment_count'];
                    $voided += (int) $person['voided_count'];
                }
                $groups[$key]['subtotal_fils'] = $subtotal;
                $groups[$key]['subtotal_aed'] =
                    PaymentService::formatAed($subtotal);
                $groups[$key]['payment_count'] = $posted;
                $groups[$key]['voided_count'] = $voided;
            }
            if ($includeCompanyDocuments
                && ($group['company']['id'] ?? null) !== null) {
                $resolved = CompanyService::resolve(
                    $this->db,
                    $group['company']['id']
                );
                if ($resolved !== null) {
                    $docs = $this->companyDocuments($resolved['id']);
                    $groups[$key]['documents'] =
                        $docs[$resolved['id']] ?? [];
                }
            }
        }
        $groupList = array_values($groups);
        usort($groupList, static function (array $a, array $b): int {
            $nameA = $a['company']['name'] ?? 'No company';
            $nameB = $b['company']['name'] ?? 'No company';
            // "No company" group last.
            if (($a['company'] === null) !== ($b['company'] === null)) {
                return $a['company'] === null ? 1 : -1;
            }
            return strcasecmp((string) $nameA, (string) $nameB);
        });

        $this->audit->log(
            $actorId,
            'report.generate',
            'report',
            $kind === 'statement' ? $labourId
                : ($kind === 'company' ? $companyId : null),
            $ip,
            'ok'
        );

        return [
            'kind' => $kind,
            'generated_at' => date('Y-m-d H:i:s'),
            'generated_by' => null,
            'filters' => [
                'company_id' => $companyId,
                'company_name' => $companyInfo['name'] ?? null,
                'date_from' => $dateFrom,
                'date_to' => $dateTo,
            ],
            'include_payments' => $includePayments,
            'include_documents' => $includeDocuments,
            'include_company_documents' => $includeCompanyDocuments,
            'summary' => [
                'labour_count' => count($people),
                'company_count' => count(array_filter(
                    $groupList,
                    static fn (array $g): bool => $g['company'] !== null
                )),
                'payment_count' => $includePayments ? $paymentCount : null,
                'voided_count' => $includePayments ? $voidedCount : null,
                'grand_total_fils' => $includePayments ? $grandTotal : null,
                'grand_total_aed' => $includePayments
                    ? PaymentService::formatAed($grandTotal) : null,
            ],
            'companies' => $groupList,
            'truncated' => $truncated,
        ];
    }

    /**
     * Active labour rows in scope (one person, one company, or all).
     * @return list<array<string, mixed>>
     */
    private function labourRows(
        ?string $labourId,
        ?int $companyInternal
    ): array {
        $stmt = $this->db->prepare(
            'SELECT l.*, c.public_id AS company_public_id,
                    c.name_enc AS company_name_enc,
                    c.key_version AS company_key_version
             FROM labour l LEFT JOIN company c ON c.id = l.company_id
             WHERE l.deleted_at IS NULL
               AND (:labour_flag = 0 OR l.public_id = :labour_pid)
               AND (:company_flag = 0 OR l.company_id = :company_id)
             ORDER BY l.id ASC
             LIMIT :limit'
        );
        $stmt->bindValue(
            ':labour_flag',
            $labourId !== null ? 1 : 0,
            PDO::PARAM_INT
        );
        Db::bindBlob($stmt, ':labour_pid', $labourId !== null
            && PublicId::isValidHex($labourId)
            ? PublicId::hexToBinary($labourId) : '');
        $stmt->bindValue(
            ':company_flag',
            $companyInternal !== null ? 1 : 0,
            PDO::PARAM_INT
        );
        $stmt->bindValue(
            ':company_id',
            $companyInternal ?? 0,
            PDO::PARAM_INT
        );
        $stmt->bindValue(':limit', self::MAX_LABOUR + 1, PDO::PARAM_INT);
        $stmt->execute();
        return $stmt->fetchAll();
    }

    /**
     * Non-deleted payments in scope, oldest first, optionally
     * inside a paid_on date range. Fixed literal query with
     * sentinel flags, like the list services.
     * @return list<array<string, mixed>>
     */
    private function payments(
        ?string $labourId,
        ?int $companyInternal,
        ?string $dateFrom,
        ?string $dateTo
    ): array {
        $stmt = $this->db->prepare(
            'SELECT p.* FROM payments p
             JOIN labour l ON l.id = p.labour_id
             WHERE p.deleted_at IS NULL AND l.deleted_at IS NULL
               AND (:labour_flag = 0 OR l.public_id = :labour_pid)
               AND (:company_flag = 0 OR l.company_id = :company_id)
               AND (:from_flag = 0 OR p.paid_on >= :date_from)
               AND (:to_flag = 0 OR p.paid_on <= :date_to)
             ORDER BY p.paid_on ASC, p.id ASC
             LIMIT :limit'
        );
        $this->bindScope($stmt, $labourId, $companyInternal);
        $stmt->bindValue(
            ':from_flag',
            $dateFrom !== null ? 1 : 0,
            PDO::PARAM_INT
        );
        $stmt->bindValue(':date_from', $dateFrom ?? '');
        $stmt->bindValue(
            ':to_flag',
            $dateTo !== null ? 1 : 0,
            PDO::PARAM_INT
        );
        $stmt->bindValue(':date_to', $dateTo ?? '');
        $stmt->bindValue(
            ':limit',
            self::MAX_PAYMENTS + 1,
            PDO::PARAM_INT
        );
        $stmt->execute();
        $out = [];
        foreach ($stmt->fetchAll() as $row) {
            $publicId = PublicId::binaryToHex((string) $row['public_id']);
            $kv = (int) $row['key_version'];
            $amount = (int) $this->fields->decrypt(
                (string) $row['amount_fils_enc'],
                FieldCipher::aad('payments', 'amount_fils_enc', $publicId),
                $kv
            );
            $out[] = [
                'id' => $publicId,
                '_labour_internal_id' => (int) $row['labour_id'],
                'amount_fils' => $amount,
                'amount_aed' => PaymentService::formatAed($amount),
                'paid_on' => (string) $row['paid_on'],
                'description' => $this->fields->decrypt(
                    (string) $row['description_enc'],
                    FieldCipher::aad(
                        'payments',
                        'description_enc',
                        $publicId
                    ),
                    $kv
                ),
                'status' => (string) $row['status'],
                'void_reason' => $row['void_reason_enc'] === null ? null
                    : $this->fields->decrypt(
                        (string) $row['void_reason_enc'],
                        FieldCipher::aad(
                            'payments',
                            'void_reason_enc',
                            $publicId
                        ),
                        $kv
                    ),
                'has_proof' => $row['proof_file_id'] !== null,
                'proof_file_available' => $row['proof_file_id'] === null
                    ? null : $this->proofAvailable(
                        (int) $row['proof_file_id']
                    ),
                'created_at' => (string) $row['created_at'],
            ];
        }
        return $out;
    }

    private function bindScope(
        \PDOStatement $stmt,
        ?string $labourId,
        ?int $companyInternal
    ): void {
        $stmt->bindValue(
            ':labour_flag',
            $labourId !== null ? 1 : 0,
            PDO::PARAM_INT
        );
        Db::bindBlob($stmt, ':labour_pid', $labourId !== null
            && PublicId::isValidHex($labourId)
            ? PublicId::hexToBinary($labourId) : '');
        $stmt->bindValue(
            ':company_flag',
            $companyInternal !== null ? 1 : 0,
            PDO::PARAM_INT
        );
        $stmt->bindValue(
            ':company_id',
            $companyInternal ?? 0,
            PDO::PARAM_INT
        );
    }

    /**
     * Labour document metadata in scope, grouped by labour
     * internal id.
     * @return array<int, list<array<string, mixed>>>
     */
    private function labourDocuments(
        ?string $labourId,
        ?int $companyInternal
    ): array {
        $stmt = $this->db->prepare(
            'SELECT f.* FROM files f
             JOIN labour l ON l.id = f.owner_id
             WHERE f.owner_type = :ot AND f.deleted_at IS NULL
               AND l.deleted_at IS NULL
               AND (:labour_flag = 0 OR l.public_id = :labour_pid)
               AND (:company_flag = 0 OR l.company_id = :company_id)
             ORDER BY f.created_at ASC, f.id ASC'
        );
        $stmt->bindValue(':ot', 'labour');
        $this->bindScope($stmt, $labourId, $companyInternal);
        $stmt->execute();
        return $this->groupDocuments($stmt->fetchAll());
    }

    /**
     * Company document metadata for one company, grouped by
     * company internal id.
     * @return array<int, list<array<string, mixed>>>
     */
    private function companyDocuments(int $companyInternal): array
    {
        $stmt = $this->db->prepare(
            'SELECT * FROM files
             WHERE owner_type = :ot AND deleted_at IS NULL
               AND owner_id = :oid
             ORDER BY created_at ASC, id ASC'
        );
        $stmt->bindValue(':ot', 'company');
        $stmt->bindValue(':oid', $companyInternal, PDO::PARAM_INT);
        $stmt->execute();
        return $this->groupDocuments($stmt->fetchAll());
    }

    /**
     * @param list<array<string, mixed>> $rows
     * @return array<int, list<array<string, mixed>>>
     */
    private function groupDocuments(array $rows): array
    {
        $out = [];
        foreach ($rows as $row) {
            $fileId = PublicId::binaryToHex((string) $row['public_id']);
            $out[(int) $row['owner_id']][] = [
                'id' => $fileId,
                'doc_type' => (string) $row['doc_type'],
                'title' => $this->fields->decrypt(
                    (string) $row['title_enc'],
                    FieldCipher::aad('files', 'title_enc', $fileId),
                    (int) $row['key_version']
                ),
                'expires_on' => $row['expires_on'],
                'created_at' => (string) $row['created_at'],
                'file_available' => $this->blobAvailable($row),
                'file_missing' => !$this->blobAvailable($row),
            ];
        }
        return $out;
    }

    private function proofAvailable(int $fileInternalId): bool
    {
        $stmt = $this->db->prepare(
            'SELECT rel_path, deleted_at FROM files WHERE id = :id'
        );
        $stmt->bindValue(':id', $fileInternalId, PDO::PARAM_INT);
        $stmt->execute();
        $row = $stmt->fetch();
        return is_array($row) && $row['deleted_at'] === null
            && $this->blobAvailable($row);
    }

    /** @param array<string, mixed> $row */
    private function blobAvailable(array $row): bool
    {
        if ($this->storageDir === null) {
            return true;
        }
        $rel = (string) ($row['rel_path'] ?? '');
        if ($rel === '' || str_contains($rel, '..')
            || str_starts_with($rel, '/')) {
            return false;
        }
        $realStorage = realpath($this->storageDir);
        $realFile = realpath($this->storageDir . '/' . $rel);
        return $realStorage !== false && $realFile !== false
            && is_file($realFile)
            && str_starts_with($realFile, $realStorage);
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function decryptLabour(array $row): array
    {
        $publicId = PublicId::binaryToHex((string) $row['public_id']);
        $kv = (int) $row['key_version'];
        $dec = fn (string $column): ?string =>
            ($row[$column] ?? null) === null ? null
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
                        'company',
                        'name_enc',
                        $companyPublicId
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
        ];
    }
}
