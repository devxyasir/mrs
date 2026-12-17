<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\Kms;
use Mrs\Crypto\PublicId;
use PDO;

/**
 * Hash-chained audit log (SPEC 14).
 * row_hash = HMAC-SHA256(K_audit, prev_hash || canonical_row), where
 * canonical_row = ts|actor_id|action|entity_type|entity_public_id_hex|
 *                 ip_hash_hex|outcome
 * ip_hash is itself an HMAC, never a plain hash of the IP.
 * The chain head row is locked inside the transaction so parallel
 * workers cannot fork the chain (OPEN-DECISIONS #6).
 * Never pass plaintext field values, tokens, or request bodies here.
 */
final class Audit
{
    public function __construct(
        private PDO $db,
        private Kms $kms,
    ) {
    }

    public function ipHash(string $ip): string
    {
        return hash_hmac('sha256', 'ip:' . $ip, $this->kms->purposeKey('audit'), true);
    }

    public function log(
        ?int $actorId,
        string $action,
        ?string $entityType,
        ?string $entityPublicIdHex,
        string $ip,
        string $outcome
    ): void {
        if (!in_array($outcome, ['ok', 'denied', 'error'], true)
            || preg_match('/^[a-z0-9_.]{1,48}$/', $action) !== 1) {
            throw new \InvalidArgumentException('invalid audit entry');
        }
        $ownTransaction = !$this->db->inTransaction();
        if ($ownTransaction) {
            $this->db->beginTransaction();
        }
        try {
            $isMysql = $this->db->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
            $head = $isMysql
                ? $this->db->query(
                    'SELECT last_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE'
                )->fetch()
                : $this->db->query(
                    'SELECT last_hash FROM audit_chain_head WHERE id = 1'
                )->fetch();
            $prevHash = is_array($head) && is_string($head['last_hash'])
                ? $head['last_hash'] : str_repeat("\0", 32);

            $now = microtime(true);
            $ts = date('Y-m-d H:i:s', (int) $now)
                . '.' . str_pad((string) (int) (($now - (int) $now) * 1000), 3, '0', STR_PAD_LEFT);
            $ipHash = $this->ipHash($ip);
            $entityBin = $entityPublicIdHex !== null
                ? hex2bin($entityPublicIdHex) : null;

            $canonical = implode('|', [
                $ts,
                $actorId === null ? '' : (string) $actorId,
                $action,
                $entityType ?? '',
                $entityPublicIdHex ?? '',
                bin2hex($ipHash),
                $outcome,
            ]);
            $rowHash = hash_hmac(
                'sha256',
                $prevHash . $canonical,
                $this->kms->purposeKey('audit'),
                true
            );

            $stmt = $this->db->prepare(
                'INSERT INTO audit_log
                 (ts, actor_id, action, entity_type, entity_public_id,
                  ip_hash, outcome, prev_hash, row_hash)
                 VALUES (:ts, :actor, :action, :etype, :eid,
                         :ip, :outcome, :prev, :row)'
            );
            $stmt->bindValue(':ts', $ts);
            $stmt->bindValue(':actor', $actorId,
                $actorId === null ? PDO::PARAM_NULL : PDO::PARAM_INT);
            $stmt->bindValue(':action', $action);
            $stmt->bindValue(':etype', $entityType,
                $entityType === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
            Db::bindBlob($stmt, ':eid', $entityBin === false ? null : $entityBin);
            Db::bindBlob($stmt, ':ip', $ipHash);
            $stmt->bindValue(':outcome', $outcome);
            Db::bindBlob($stmt, ':prev', $prevHash);
            Db::bindBlob($stmt, ':row', $rowHash);
            $stmt->execute();

            $update = $this->db->prepare(
                'UPDATE audit_chain_head SET last_hash = :hash WHERE id = 1'
            );
            Db::bindBlob($update, ':hash', $rowHash);
            $update->execute();

            if ($ownTransaction) {
                $this->db->commit();
            }
        } catch (\Throwable $e) {
            if ($ownTransaction && $this->db->inTransaction()) {
                $this->db->rollBack();
            }
            throw $e;
        }
    }

    /** Verify the whole chain. Returns true if intact. */
    public function verifyChain(): bool
    {
        $rows = $this->db->query(
            'SELECT ts, actor_id, action, entity_type, entity_public_id,
                    ip_hash, outcome, prev_hash, row_hash
             FROM audit_log ORDER BY id ASC'
        )->fetchAll();
        $prevHash = str_repeat("\0", 32);
        foreach ($rows as $row) {
            if (!hash_equals($prevHash, (string) $row['prev_hash'])) {
                return false;
            }
            $canonical = implode('|', [
                (string) $row['ts'],
                $row['actor_id'] === null ? '' : (string) $row['actor_id'],
                (string) $row['action'],
                (string) ($row['entity_type'] ?? ''),
                $row['entity_public_id'] === null
                    ? '' : bin2hex((string) $row['entity_public_id']),
                bin2hex((string) $row['ip_hash']),
                (string) $row['outcome'],
            ]);
            $expected = hash_hmac(
                'sha256',
                $prevHash . $canonical,
                $this->kms->purposeKey('audit'),
                true
            );
            if (!hash_equals($expected, (string) $row['row_hash'])) {
                return false;
            }
            $prevHash = (string) $row['row_hash'];
        }
        return true;
    }

    /**
     * Read-only audit listing with filters (SPEC 1 Audit, 12.3).
     * @return array{total: int, page: int,
     *               items: list<array<string, mixed>>}
     */
    public function listEntries(
        ?string $fromDate,
        ?string $toDate,
        ?string $actorPublicId,
        ?string $action,
        int $page
    ): array {
        $page = max(1, $page);
        $perPage = 25;
        $from = $fromDate !== null ? $fromDate . ' 00:00:00' : '1970-01-01 00:00:00';
        $to = $toDate !== null ? $toDate . ' 23:59:59' : '2999-12-31 23:59:59';
        $actionFilter = $action !== null && $action !== '' ? $action : null;
        $actorId = null;
        if ($actorPublicId !== null) {
            $stmt = $this->db->prepare(
                'SELECT id FROM users WHERE public_id = :pid'
            );
            Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($actorPublicId));
            $stmt->execute();
            $row = $stmt->fetch();
            $actorId = is_array($row) ? (int) $row['id'] : -1;
        }
        $count = $this->db->prepare(
            'SELECT COUNT(*) AS c FROM audit_log
             WHERE ts >= :from AND ts <= :to
               AND (:action_a IS NULL OR action = :action_b)
               AND (:actor_a IS NULL OR actor_id = :actor_b)'
        );
        $count->bindValue(':from', $from);
        $count->bindValue(':to', $to);
        foreach ([':action_a', ':action_b'] as $name) {
            $count->bindValue($name, $actionFilter,
                $actionFilter === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
        }
        foreach ([':actor_a', ':actor_b'] as $name) {
            $count->bindValue($name, $actorId,
                $actorId === null ? PDO::PARAM_NULL : PDO::PARAM_INT);
        }
        $count->execute();
        $total = (int) $count->fetch()['c'];

        $stmt = $this->db->prepare(
            'SELECT a.ts, a.action, a.entity_type, a.entity_public_id,
                    a.outcome, u.username AS actor_username
             FROM audit_log a
             LEFT JOIN users u ON u.id = a.actor_id
             WHERE a.ts >= :from AND a.ts <= :to
               AND (:action_a IS NULL OR a.action = :action_b)
               AND (:actor_a IS NULL OR a.actor_id = :actor_b)
             ORDER BY a.id DESC LIMIT :limit OFFSET :offset'
        );
        $stmt->bindValue(':from', $from);
        $stmt->bindValue(':to', $to);
        foreach ([':action_a', ':action_b'] as $name) {
            $stmt->bindValue($name, $actionFilter,
                $actionFilter === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
        }
        foreach ([':actor_a', ':actor_b'] as $name) {
            $stmt->bindValue($name, $actorId,
                $actorId === null ? PDO::PARAM_NULL : PDO::PARAM_INT);
        }
        $stmt->bindValue(':limit', $perPage, PDO::PARAM_INT);
        $stmt->bindValue(':offset', ($page - 1) * $perPage, PDO::PARAM_INT);
        $stmt->execute();
        $items = [];
        foreach ($stmt->fetchAll() as $row) {
            $items[] = [
                'ts' => (string) $row['ts'],
                'actor' => $row['actor_username'],
                'action' => (string) $row['action'],
                'entity_type' => $row['entity_type'],
                'entity_id' => $row['entity_public_id'] !== null
                    ? PublicId::binaryToHex((string) $row['entity_public_id'])
                    : null,
                'outcome' => (string) $row['outcome'],
            ];
        }
        return ['total' => $total, 'page' => $page, 'items' => $items];
    }
}
