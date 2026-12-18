<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\Kms;
use Mrs\Crypto\PublicId;
use PDO;

/**
 * Payments (SPEC 1 Finance, 6; v1.1): amount in integer fils,
 * encrypted. Edit (amount/date/description) is audited; delete is a
 * soft delete (admin + re-auth) excluded from lists and totals. Void
 * remains the accounting correction: row stays visible as voided with
 * a reason, also excluded from totals.
 */
final class PaymentService
{
    public function __construct(
        private PDO $db,
        private Kms $kms,
        private FieldCipher $fields,
        private Audit $audit,
        private LabourService $labour,
        private FileService $files,
    ) {
    }

    public static function formatAed(int $fils): string
    {
        return number_format($fils / 100, 2, '.', ',');
    }

    /**
     * @return string payment public_id hex
     */
    public function create(
        string $labourPublicId,
        int $amountFils,
        string $paidOn,
        string $description,
        ?string $proofFileId,
        int $actorId,
        string $ip
    ): string {
        $labourId = $this->labour->internalId($labourPublicId);
        if ($labourId === null) {
            throw new DomainException('E_NOT_FOUND');
        }
        $publicId = PublicId::generateHex();
        $this->db->beginTransaction();
        try {
            $stmt = $this->db->prepare(
                'INSERT INTO payments
                 (public_id, labour_id, amount_fils_enc, paid_on,
                  description_enc, proof_file_id, status, void_reason_enc,
                  key_version, created_by, created_at)
                 VALUES (:pid, :labour, :amount, :paid, :desc, NULL,
                         :status, NULL, :kv, :actor, :now)'
            );
            Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($publicId));
            $stmt->bindValue(':labour', $labourId, PDO::PARAM_INT);
            Db::bindBlob($stmt, ':amount', $this->fields->encrypt(
                (string) $amountFils,
                FieldCipher::aad('payments', 'amount_fils_enc', $publicId)
            ));
            $stmt->bindValue(':paid', $paidOn);
            Db::bindBlob($stmt, ':desc', $this->fields->encrypt(
                $description,
                FieldCipher::aad('payments', 'description_enc', $publicId)
            ));
            $stmt->bindValue(':status', 'posted');
            $stmt->bindValue(':kv', $this->kms->currentVersion(), PDO::PARAM_INT);
            $stmt->bindValue(':actor', $actorId, PDO::PARAM_INT);
            $stmt->bindValue(':now', date('Y-m-d H:i:s'));
            $stmt->execute();
            $paymentId = (int) $this->db->lastInsertId();

            if ($proofFileId !== null) {
                $fileInternalId = $this->files->attachStagedToPayment(
                    $proofFileId, $paymentId, $actorId
                );
                if ($fileInternalId === null) {
                    throw new DomainException('E_VALIDATION');
                }
                $update = $this->db->prepare(
                    'UPDATE payments SET proof_file_id = :fid WHERE id = :id'
                );
                $update->bindValue(':fid', $fileInternalId, PDO::PARAM_INT);
                $update->bindValue(':id', $paymentId, PDO::PARAM_INT);
                $update->execute();
            }
            $this->db->commit();
        } catch (\Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
        $this->audit->log($actorId, 'payment.create', 'payment', $publicId, $ip, 'ok');
        return $publicId;
    }

    /**
     * @return array{total: int, page: int, items: list<array<string, mixed>>}
     */
    public function list(
        ?string $labourPublicId,
        int $page,
        ?string $companyId = null
    ): array {
        $page = max(1, $page);
        $perPage = 25;
        $labourId = null;
        if ($labourPublicId !== null) {
            $labourId = $this->labour->internalId($labourPublicId);
            if ($labourId === null) {
                throw new DomainException('E_NOT_FOUND');
            }
        }
        $companyInternal = CompanyService::filterInternalId(
            $this->db, $companyId
        );
        $count = $this->db->prepare(
            'SELECT COUNT(*) AS c FROM payments p
             JOIN labour l ON l.id = p.labour_id
             WHERE p.deleted_at IS NULL
               AND (:labour_flag = 0 OR p.labour_id = :lid)
               AND (:company_flag = 0 OR l.company_id = :company_id)'
        );
        $stmt = $this->db->prepare(
            'SELECT p.*, l.public_id AS labour_public_id
             FROM payments p JOIN labour l ON l.id = p.labour_id
             WHERE p.deleted_at IS NULL
               AND (:labour_flag = 0 OR p.labour_id = :lid)
               AND (:company_flag = 0 OR l.company_id = :company_id)
             ORDER BY p.paid_on DESC, p.id DESC
             LIMIT :limit OFFSET :offset'
        );
        foreach ([$count, $stmt] as $query) {
            $query->bindValue(
                ':labour_flag', $labourId !== null ? 1 : 0, PDO::PARAM_INT
            );
            $query->bindValue(':lid', $labourId ?? 0, PDO::PARAM_INT);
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
        return [
            'total' => $total,
            'page' => $page,
            'items' => array_map(
                fn (array $row): array => $this->decryptRow($row),
                $stmt->fetchAll()
            ),
        ];
    }

    public function void(
        string $publicId,
        string $reason,
        int $actorId,
        string $ip
    ): bool {
        if (!PublicId::isValidHex($publicId)) {
            return false;
        }
        $stmt = $this->db->prepare(
            'SELECT * FROM payments WHERE public_id = :pid'
        );
        Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($publicId));
        $stmt->execute();
        $row = $stmt->fetch();
        if (!is_array($row) || $row['status'] !== 'posted'
            || ($row['deleted_at'] ?? null) !== null) {
            return false;
        }
        $update = $this->db->prepare(
            'UPDATE payments SET status = :status,
                void_reason_enc = :reason
             WHERE id = :id AND status = :posted'
        );
        $update->bindValue(':status', 'voided');
        Db::bindBlob($update, ':reason', $this->fields->encrypt(
            $reason,
            FieldCipher::aad('payments', 'void_reason_enc', $publicId)
        ));
        $update->bindValue(':id', (int) $row['id'], PDO::PARAM_INT);
        $update->bindValue(':posted', 'posted');
        $update->execute();
        if ($update->rowCount() !== 1) {
            return false;
        }
        $this->audit->log($actorId, 'payment.void', 'payment', $publicId, $ip, 'ok');
        return true;
    }

    /** One payment by public id, or null (deleted rows hidden). */
    public function get(string $publicId): ?array
    {
        $row = $this->findRow($publicId);
        return $row === null ? null : $this->decryptRow($row);
    }

    /** Edit amount/date/description of a posted payment (audited). */
    public function update(
        string $publicId,
        int $amountFils,
        string $paidOn,
        string $description,
        int $actorId,
        string $ip
    ): bool {
        $row = $this->findRow($publicId);
        if ($row === null || $row['status'] !== 'posted') {
            return false;
        }
        $stmt = $this->db->prepare(
            'UPDATE payments SET amount_fils_enc = :amount,
                paid_on = :paid, description_enc = :desc,
                updated_at = :now
             WHERE id = :id AND deleted_at IS NULL'
        );
        Db::bindBlob($stmt, ':amount', $this->fields->encrypt(
            (string) $amountFils,
            FieldCipher::aad('payments', 'amount_fils_enc', $publicId)
        ));
        $stmt->bindValue(':paid', $paidOn);
        Db::bindBlob($stmt, ':desc', $this->fields->encrypt(
            $description,
            FieldCipher::aad('payments', 'description_enc', $publicId)
        ));
        $stmt->bindValue(':now', date('Y-m-d H:i:s'));
        $stmt->bindValue(':id', (int) $row['id'], PDO::PARAM_INT);
        $stmt->execute();
        if ($stmt->rowCount() !== 1) {
            return false;
        }
        $this->audit->log($actorId, 'payment.update', 'payment', $publicId, $ip, 'ok');
        return true;
    }

    /** Soft delete (admin + re-auth at handler layer). Audited. */
    public function delete(string $publicId, int $actorId, string $ip): bool
    {
        $row = $this->findRow($publicId);
        if ($row === null) {
            return false;
        }
        $stmt = $this->db->prepare(
            'UPDATE payments SET deleted_at = :now_a, updated_at = :now_b
             WHERE id = :id AND deleted_at IS NULL'
        );
        $now = date('Y-m-d H:i:s');
        $stmt->bindValue(':now_a', $now);
        $stmt->bindValue(':now_b', $now);
        $stmt->bindValue(':id', (int) $row['id'], PDO::PARAM_INT);
        $stmt->execute();
        if ($stmt->rowCount() !== 1) {
            return false;
        }
        $this->audit->log($actorId, 'payment.delete', 'payment', $publicId, $ip, 'ok');
        return true;
    }

    /**
     * Finance tab (v1.1): every active labour with total paid (posted,
     * not deleted), payment count and last payment date. Optional
     * search matches name/contact/passport/site substring on decrypted
     * values server-side; paginated 25/page. Amounts are encrypted, so
     * totals decrypt in PHP (fine at v1 scale, OPEN-DECISIONS #13).
     * @return array{total: int, page: int,
     *               items: list<array<string, mixed>>,
     *               grand_total_fils: int, grand_total_aed: string}
     */
    public function financeList(
        ?string $search,
        int $page,
        ?string $companyId = null
    ): array {
        $page = max(1, $page);
        $perPage = 25;
        $labour = $this->labour->list(null, null, 1, $companyId);
        $all = $labour['items'];
        $pages = (int) ceil($labour['total'] / 25);
        for ($i = 2; $i <= $pages; $i++) {
            $all = array_merge(
                $all, $this->labour->list(null, null, $i, $companyId)['items']
            );
        }
        $stmt = $this->db->prepare(
            'SELECT p.*, l.public_id AS labour_public_id
             FROM payments p JOIN labour l ON l.id = p.labour_id
             WHERE p.deleted_at IS NULL AND p.status = :status'
        );
        $stmt->execute([':status' => 'posted']);
        $byLabour = [];
        foreach ($stmt->fetchAll() as $row) {
            $lid = PublicId::binaryToHex((string) $row['labour_public_id']);
            $byLabour[$lid] ??= ['total' => 0, 'count' => 0, 'last' => null];
            $byLabour[$lid]['total'] += $this->amountOf($row);
            $byLabour[$lid]['count']++;
            $paidOn = (string) $row['paid_on'];
            if ($byLabour[$lid]['last'] === null
                || $paidOn > $byLabour[$lid]['last']) {
                $byLabour[$lid]['last'] = $paidOn;
            }
        }
        $items = [];
        $grand = 0;
        foreach ($all as $person) {
            $agg = $byLabour[$person['id']]
                ?? ['total' => 0, 'count' => 0, 'last' => null];
            if ($search !== null && $search !== '') {
                $haystack = mb_strtolower(implode(' ', array_filter([
                    $person['full_name'], $person['contact1'],
                    $person['contact2'], $person['passport'],
                    $person['site'], $person['company_name'] ?? null,
                ])));
                if (!str_contains($haystack, mb_strtolower($search))) {
                    continue;
                }
            }
            $grand += $agg['total'];
            $items[] = [
                'labour_id' => $person['id'],
                'company_id' => $person['company_id'] ?? null,
                'company_name' => $person['company_name'] ?? null,
                'full_name' => $person['full_name'],
                'contact1' => $person['contact1'],
                'site' => $person['site'],
                'total_paid_fils' => $agg['total'],
                'total_paid_aed' => self::formatAed($agg['total']),
                'payment_count' => $agg['count'],
                'last_payment_date' => $agg['last'],
            ];
        }
        usort($items, static fn (array $a, array $b): int =>
            strcmp((string) $a['full_name'], (string) $b['full_name']));
        return [
            'total' => count($items),
            'page' => $page,
            'items' => array_slice($items, ($page - 1) * $perPage, $perPage),
            'grand_total_fils' => $grand,
            'grand_total_aed' => self::formatAed($grand),
        ];
    }

    /** Total paid to one labour (posted, not deleted), fils. */
    public function labourTotalFils(string $labourPublicId): int
    {
        $finance = $this->financeList(null, 1);
        $pages = (int) ceil($finance['total'] / 25);
        for ($i = 1; $i <= max(1, $pages); $i++) {
            $items = $i === 1 ? $finance['items']
                : $this->financeList(null, $i)['items'];
            foreach ($items as $item) {
                if ($item['labour_id'] === $labourPublicId) {
                    return (int) $item['total_paid_fils'];
                }
            }
        }
        return 0;
    }

    /**
     * Dashboard extras (v1.1): top labour by total paid, totals by
     * site and country, recent payments, this vs last month.
     * @return array<string, mixed>
     */
    public function dashboardExtras(?string $companyId = null): array
    {
        $finance = $this->financeList(null, 1, $companyId);
        $all = $finance['items'];
        $pages = (int) ceil($finance['total'] / 25);
        for ($i = 2; $i <= $pages; $i++) {
            $all = array_merge(
                $all, $this->financeList(null, $i, $companyId)['items']
            );
        }
        $top = array_values(array_filter(
            $all,
            static fn (array $i): bool => $i['total_paid_fils'] > 0
        ));
        usort($top, static fn (array $a, array $b): int =>
            $b['total_paid_fils'] <=> $a['total_paid_fils']);
        $top = array_slice($top, 0, 5);

        // Site/country breakdown from decrypted labour records.
        $labour = $this->labour->list(null, null, 1, $companyId);
        $people = $labour['items'];
        $lpages = (int) ceil($labour['total'] / 25);
        for ($i = 2; $i <= $lpages; $i++) {
            $people = array_merge(
                $people,
                $this->labour->list(null, null, $i, $companyId)['items']
            );
        }
        $totalsById = [];
        foreach ($all as $item) {
            $totalsById[$item['labour_id']] = $item['total_paid_fils'];
        }
        $bySite = [];
        $byCountry = [];
        foreach ($people as $person) {
            $amount = $totalsById[$person['id']] ?? 0;
            if ($amount <= 0) {
                continue;
            }
            $bySite[$person['site']] = ($bySite[$person['site']] ?? 0) + $amount;
            $byCountry[$person['country']] =
                ($byCountry[$person['country']] ?? 0) + $amount;
        }
        $breakdown = static function (array $map): array {
            arsort($map);
            $out = [];
            foreach (array_slice($map, 0, 6, true) as $label => $fils) {
                $out[] = [
                    'label' => (string) $label,
                    'total_fils' => $fils,
                    'total_aed' => self::formatAed($fils),
                ];
            }
            return $out;
        };

        $recent = [];
        foreach (array_slice($this->list(null, 1, $companyId)['items'], 0, 8) as $p) {
            $person = $this->labour->get($p['labour_id']);
            $recent[] = [
                'id' => $p['id'],
                'labour_id' => $p['labour_id'],
                'labour_name' => $person['full_name'] ?? '—',
                'company_id' => $person['company_id'] ?? null,
                'company_name' => $person['company_name'] ?? null,
                'amount_aed' => $p['amount_aed'],
                'paid_on' => $p['paid_on'],
                'description' => $p['description'],
                'status' => $p['status'],
            ];
        }

        $byMonth = $this->totals($companyId)['by_month'];
        $thisMonth = $byMonth[count($byMonth) - 1]['total_fils'];
        $lastMonth = $byMonth[count($byMonth) - 2]['total_fils'];
        $delta = $thisMonth - $lastMonth;
        return [
            'grand_total_fils' => $finance['grand_total_fils'],
            'grand_total_aed' => $finance['grand_total_aed'],
            'top_labour' => $top,
            'payments_by_site' => $breakdown($bySite),
            'payments_by_country' => $breakdown($byCountry),
            'recent_payments' => $recent,
            'this_month_fils' => $thisMonth,
            'this_month_aed' => self::formatAed($thisMonth),
            'last_month_fils' => $lastMonth,
            'last_month_aed' => self::formatAed($lastMonth),
            'month_delta_fils' => $delta,
            'month_delta_aed' => self::formatAed(abs($delta)),
            'month_delta_percent' => $lastMonth > 0
                ? round($delta / $lastMonth * 100, 1) : null,
        ];
    }

    /** @return array<string, mixed>|null joined row, deleted hidden */
    private function findRow(string $publicId): ?array
    {
        if (!PublicId::isValidHex($publicId)) {
            return null;
        }
        $stmt = $this->db->prepare(
            'SELECT p.*, l.public_id AS labour_public_id
             FROM payments p JOIN labour l ON l.id = p.labour_id
             WHERE p.public_id = :pid AND p.deleted_at IS NULL'
        );
        Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($publicId));
        $stmt->execute();
        $row = $stmt->fetch();
        return is_array($row) ? $row : null;
    }

    /**
     * Posted-payment totals for dashboard: current month and last 12
     * months. Amounts are encrypted, so this decrypts in PHP
     * (OPEN-DECISIONS #13; fine at v1 scale).
     * @return array{month_total_fils: int,
     *               by_month: list<array{month: string, total_fils: int}>}
     */
    public function totals(?string $companyId = null): array
    {
        $from = date('Y-m-01', strtotime('-11 months'));
        $companyInternal = CompanyService::filterInternalId(
            $this->db, $companyId
        );
        $stmt = $this->db->prepare(
            'SELECT p.* FROM payments p
             JOIN labour l ON l.id = p.labour_id
             WHERE p.status = :status AND p.paid_on >= :from
               AND p.deleted_at IS NULL
               AND (:company_flag = 0 OR l.company_id = :company_id)'
        );
        $stmt->bindValue(':status', 'posted');
        $stmt->bindValue(':from', $from);
        $stmt->bindValue(
            ':company_flag', $companyInternal !== null ? 1 : 0,
            PDO::PARAM_INT
        );
        $stmt->bindValue(
            ':company_id', $companyInternal ?? 0, PDO::PARAM_INT
        );
        $stmt->execute();
        $byMonth = [];
        for ($i = 11; $i >= 0; $i--) {
            $byMonth[date('Y-m', strtotime('-' . $i . ' months'))] = 0;
        }
        $monthTotal = 0;
        $currentMonth = date('Y-m');
        foreach ($stmt->fetchAll() as $row) {
            $amount = $this->amountOf($row);
            $month = substr((string) $row['paid_on'], 0, 7);
            if (isset($byMonth[$month])) {
                $byMonth[$month] += $amount;
            }
            if ($month === $currentMonth) {
                $monthTotal += $amount;
            }
        }
        $series = [];
        foreach ($byMonth as $month => $total) {
            $series[] = ['month' => $month, 'total_fils' => $total];
        }
        return ['month_total_fils' => $monthTotal, 'by_month' => $series];
    }

    /** @param array<string, mixed> $row */
    private function amountOf(array $row): int
    {
        $publicId = PublicId::binaryToHex((string) $row['public_id']);
        return (int) $this->fields->decrypt(
            (string) $row['amount_fils_enc'],
            FieldCipher::aad('payments', 'amount_fils_enc', $publicId),
            (int) $row['key_version']
        );
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function decryptRow(array $row): array
    {
        $publicId = PublicId::binaryToHex((string) $row['public_id']);
        $kv = (int) $row['key_version'];
        $proofId = null;
        $proofAvailable = null;
        if ($row['proof_file_id'] !== null) {
            $stmt = $this->db->prepare(
                'SELECT * FROM files WHERE id = :id'
            );
            $stmt->execute([':id' => (int) $row['proof_file_id']]);
            $file = $stmt->fetch();
            if (is_array($file)) {
                $proofId = PublicId::binaryToHex((string) $file['public_id']);
                $proofAvailable = $file['deleted_at'] === null
                    && $this->files->blobAvailable($file);
            }
        }
        return [
            'id' => $publicId,
            'labour_id' => PublicId::binaryToHex(
                (string) $row['labour_public_id']
            ),
            'amount_fils' => $this->amountOf($row),
            'amount_aed' => self::formatAed($this->amountOf($row)),
            'paid_on' => (string) $row['paid_on'],
            'description' => $this->fields->decrypt(
                (string) $row['description_enc'],
                FieldCipher::aad('payments', 'description_enc', $publicId),
                $kv
            ),
            'proof_file_id' => $proofId,
            'proof_file_available' => $proofAvailable,
            'proof_file_missing' => $proofAvailable === false,
            'status' => (string) $row['status'],
            'void_reason' => $row['void_reason_enc'] === null ? null
                : $this->fields->decrypt(
                    (string) $row['void_reason_enc'],
                    FieldCipher::aad('payments', 'void_reason_enc', $publicId),
                    $kv
                ),
            'created_at' => (string) $row['created_at'],
            'updated_at' => $row['updated_at'] ?? null,
        ];
    }
}
