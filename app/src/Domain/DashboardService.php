<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\PublicId;
use PDO;

/** Dashboard cards (SPEC 1 Dashboard, 12.3 screen 2). */
final class DashboardService
{
    public function __construct(
        private PDO $db,
        private FieldCipher $fields,
        private PaymentService $payments,
    ) {
    }

    /**
     * Dashboard stats, optionally scoped to one company (public_id
     * hex; unknown/archived scopes to nothing). The companies
     * breakdown is always returned, scoped or not.
     * @return array<string, mixed>
     */
    public function stats(string $role, ?string $companyId = null): array
    {
        $companyInternal = CompanyService::filterInternalId(
            $this->db, $companyId
        );
        $count = $this->db->prepare(
            'SELECT COUNT(*) AS c FROM labour
             WHERE deleted_at IS NULL
               AND (:company_flag = 0 OR company_id = :company_id)'
        );
        $count->bindValue(
            ':company_flag', $companyInternal !== null ? 1 : 0,
            PDO::PARAM_INT
        );
        $count->bindValue(
            ':company_id', $companyInternal ?? 0, PDO::PARAM_INT
        );
        $count->execute();
        $totalLabour = (int) $count->fetch()['c'];

        $totals = $this->payments->totals($companyId);

        // Company docs expiring within 60 days (or already expired).
        $stmt = $this->db->prepare(
            'SELECT f.*, c.public_id AS company_public_id
             FROM files f
             LEFT JOIN company c ON c.id = f.owner_id
             WHERE f.owner_type = :ot AND f.deleted_at IS NULL
               AND f.expires_on IS NOT NULL AND f.expires_on <= :until
               AND (:company_flag = 0 OR f.owner_id = :company_id)
             ORDER BY f.expires_on ASC'
        );
        $stmt->bindValue(':ot', 'company');
        $stmt->bindValue(
            ':until', date('Y-m-d', strtotime('+60 days'))
        );
        $stmt->bindValue(
            ':company_flag', $companyInternal !== null ? 1 : 0,
            PDO::PARAM_INT
        );
        $stmt->bindValue(
            ':company_id', $companyInternal ?? 0, PDO::PARAM_INT
        );
        $stmt->execute();
        $expiring = [];
        foreach ($stmt->fetchAll() as $row) {
            $fileId = PublicId::binaryToHex((string) $row['public_id']);
            $expiring[] = [
                'id' => $fileId,
                'company_id' => ($row['company_public_id'] ?? null) !== null
                    ? PublicId::binaryToHex(
                        (string) $row['company_public_id']
                    )
                    : null,
                'doc_type' => (string) $row['doc_type'],
                'title' => $this->fields->decrypt(
                    (string) $row['title_enc'],
                    FieldCipher::aad('files', 'title_enc', $fileId),
                    (int) $row['key_version']
                ),
                'expires_on' => (string) $row['expires_on'],
            ];
        }

        // Labour missing passport / id / picture documents.
        $missing = $this->db->prepare(
            'SELECT l.public_id, c.public_id AS company_public_id,
                    (SELECT COUNT(*) FROM files f
                     WHERE f.owner_type = :ot_a AND f.owner_id = l.id
                       AND f.doc_type = :passport
                       AND f.deleted_at IS NULL) AS has_passport,
                    (SELECT COUNT(*) FROM files f
                     WHERE f.owner_type = :ot_b AND f.owner_id = l.id
                       AND f.doc_type = :id_doc
                       AND f.deleted_at IS NULL) AS has_id,
                    (SELECT COUNT(*) FROM files f
                     WHERE f.owner_type = :ot_c AND f.owner_id = l.id
                       AND f.doc_type = :picture
                       AND f.deleted_at IS NULL) AS has_picture
             FROM labour l
             LEFT JOIN company c ON c.id = l.company_id
             WHERE l.deleted_at IS NULL
               AND (:company_flag = 0 OR l.company_id = :company_id)'
        );
        $missing->bindValue(':ot_a', 'labour');
        $missing->bindValue(':ot_b', 'labour');
        $missing->bindValue(':ot_c', 'labour');
        $missing->bindValue(':passport', 'passport');
        $missing->bindValue(':id_doc', 'id');
        $missing->bindValue(':picture', 'picture');
        $missing->bindValue(
            ':company_flag', $companyInternal !== null ? 1 : 0,
            PDO::PARAM_INT
        );
        $missing->bindValue(
            ':company_id', $companyInternal ?? 0, PDO::PARAM_INT
        );
        $missing->execute();
        $missingDocs = [];
        foreach ($missing->fetchAll() as $row) {
            $lack = [];
            if ((int) $row['has_passport'] === 0) {
                $lack[] = 'passport';
            }
            if ((int) $row['has_id'] === 0) {
                $lack[] = 'id';
            }
            if ((int) $row['has_picture'] === 0) {
                $lack[] = 'picture';
            }
            if ($lack !== []) {
                $missingDocs[] = [
                    'labour_id' => PublicId::binaryToHex(
                        (string) $row['public_id']
                    ),
                    'company_id' =>
                        ($row['company_public_id'] ?? null) !== null
                            ? PublicId::binaryToHex(
                                (string) $row['company_public_id']
                            )
                            : null,
                    'missing' => $lack,
                ];
            }
        }

        $result = [
            'total_labour' => $totalLabour,
            'month_payments_fils' => $totals['month_total_fils'],
            'month_payments_aed' => PaymentService::formatAed(
                $totals['month_total_fils']
            ),
            'payments_by_month' => $totals['by_month'],
            'expiring_company_docs' => $expiring,
            'labour_missing_docs_count' => count($missingDocs),
            'labour_missing_docs' => array_slice($missingDocs, 0, 50),
            'companies' => array_map(
                static fn (array $entry): array => [
                    'id' => $entry['id'],
                    'name' => $entry['name'],
                    'labour_count' => $entry['labour_count'],
                    'total_paid_fils' => $entry['total_paid_fils'],
                    'total_paid_aed' => $entry['total_paid_aed'],
                ],
                CompanyService::breakdown($this->db, $this->fields)
            ),
        ];

        // Finance visuals only for roles allowed to see payments.
        if (in_array($role, ['admin', 'manager', 'accountant'], true)) {
            $result = array_merge(
                $result, $this->payments->dashboardExtras($companyId)
            );
        }

        if ($role === 'admin') {
            $recent = $this->db->prepare(
                'SELECT a.ts, a.action, a.outcome, u.username
                 FROM audit_log a
                 LEFT JOIN users u ON u.id = a.actor_id
                 ORDER BY a.id DESC LIMIT :limit'
            );
            $recent->bindValue(':limit', 10, PDO::PARAM_INT);
            $recent->execute();
            $result['recent_audit'] = $recent->fetchAll();
        }
        return $result;
    }
}
