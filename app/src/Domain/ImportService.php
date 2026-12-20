<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\BlindIndex;
use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\Kms;
use Mrs\Crypto\Password;
use Mrs\Crypto\PublicId;
use PDO;

/**
 * Admin-only database import/restore for the two MRS export formats:
 * decrypted SQL (plain readable tables) and encrypted backup SQL
 * (raw current-schema rows). Uploaded SQL is NEVER executed: a
 * strict parser accepts only whitelisted INSERT statements (plus
 * our own CREATE TABLE / SET NAMES headers), validates every
 * table/column/value, and inserts through prepared statements in
 * one transaction with rollback on any error. Requires BOTH the
 * admin password and the export password (verified/throttled by
 * ExportService) and is audit-logged.
 *
 * Decrypted import re-encrypts every field with the CURRENT
 * master.key and rebuilds blind indexes/name tokens, so a plain
 * export from another install becomes fully usable here. Document
 * blobs are not in the SQL: file metadata is restored and missing
 * blobs surface as "Missing file" with the existing Re-upload flow.
 * Users from a decrypted file carry no password hashes, so new
 * usernames are created DISABLED with an unusable random password;
 * the admin resets their password in Users to enable them.
 * Sessions/tokens are never imported. The current admin account
 * is never overwritten or deleted.
 */
final class ImportService
{
    public const MAX_BYTES = 26214400; // 25 MiB
    private const MAX_ROWS = 200000;

    /** Decrypted-format whitelist: table => columns. */
    private const PLAIN = [
        'users' => ['id', 'public_id', 'username', 'role', 'status',
            'created_at', 'updated_at'],
        'company' => ['id', 'public_id', 'name', 'owner_name',
            'extra', 'created_at', 'updated_at', 'archived_at'],
        'labour' => ['id', 'public_id', 'company_id', 'full_name',
            'country', 'passport', 'eid', 'site', 'contact1',
            'contact2', 'created_by', 'created_at', 'updated_at',
            'deleted_at'],
        'payments' => ['id', 'public_id', 'labour_id', 'amount_fils',
            'amount_aed', 'description', 'paid_on', 'proof_file_id',
            'status', 'void_reason', 'created_by', 'created_at',
            'updated_at', 'deleted_at'],
        'files' => ['id', 'public_id', 'owner_type', 'owner_id',
            'doc_type', 'title', 'mime', 'size_bytes', 'rel_path',
            'expires_on', 'created_by', 'created_at', 'deleted_at'],
        'audit_log' => ['id', 'ts', 'actor_id', 'action',
            'entity_type', 'entity_public_id', 'outcome'],
    ];

    /** Encrypted-backup whitelist: table => columns (raw schema). */
    private const RAW = [
        'users' => ['id', 'public_id', 'username', 'pw_hash',
            'totp_secret_enc', 'recovery_hashes_enc', 'role', 'status',
            'failed_attempts', 'locked_until', 'totp_last_step',
            'key_version', 'created_at', 'updated_at'],
        'company' => ['id', 'public_id', 'name_enc', 'owner_name_enc',
            'extra_enc', 'key_version', 'created_at', 'updated_at',
            'archived_at'],
        'labour' => ['id', 'public_id', 'company_id', 'full_name_enc',
            'name_full_idx', 'country_enc', 'country_idx',
            'passport_enc', 'passport_idx', 'eid_enc', 'eid_idx',
            'site_enc', 'site_idx', 'contact1_enc', 'contact1_idx',
            'contact2_enc', 'contact2_idx', 'key_version',
            'created_by', 'created_at', 'updated_at', 'deleted_at'],
        'labour_name_tokens' => ['labour_id', 'token_idx'],
        'payments' => ['id', 'public_id', 'labour_id',
            'amount_fils_enc', 'description_enc', 'paid_on',
            'proof_file_id', 'status', 'void_reason_enc',
            'key_version', 'created_by', 'created_at', 'updated_at',
            'deleted_at'],
        'files' => ['id', 'public_id', 'owner_type', 'owner_id',
            'doc_type', 'title_enc', 'mime', 'size_bytes', 'rel_path',
            'wrapped_dek', 'key_version', 'expires_on', 'created_by',
            'created_at', 'deleted_at'],
        'audit_log' => ['id', 'ts', 'actor_id', 'action',
            'entity_type', 'entity_public_id', 'ip_hash', 'outcome',
            'prev_hash', 'row_hash'],
        'audit_chain_head' => ['id', 'last_hash'],
        'app_settings' => ['setting_key', 'setting_value',
            'updated_at'],
    ];

    /** Raw columns stored as binary (exported as X'hex'). */
    private const BINARY = [
        'public_id', 'totp_secret_enc', 'recovery_hashes_enc',
        'name_enc', 'owner_name_enc', 'extra_enc', 'full_name_enc',
        'name_full_idx', 'country_enc', 'country_idx',
        'passport_enc', 'passport_idx', 'eid_enc', 'eid_idx',
        'site_enc', 'site_idx', 'contact1_enc', 'contact1_idx',
        'contact2_enc', 'contact2_idx', 'token_idx',
        'amount_fils_enc', 'description_enc', 'void_reason_enc',
        'title_enc', 'wrapped_dek', 'entity_public_id', 'ip_hash',
        'prev_hash', 'row_hash', 'last_hash',
    ];

    public function __construct(
        private PDO $db,
        private Kms $kms,
        private FieldCipher $fields,
        private BlindIndex $index,
        private Password $passwords,
        private Audit $audit,
        private ExportService $export,
        private ?string $storageDir = null,
    ) {
    }

    /**
     * @return array<string, mixed> import report with counts
     */
    public function importSql(
        int $userId,
        string $adminPassword,
        string $exportPassword,
        string $sql,
        string $mode,
        string $ip
    ): array {
        if (!in_array($mode, ['replace', 'merge'], true)
            || $sql === '' || strlen($sql) > self::MAX_BYTES) {
            throw new DomainException('E_VALIDATION');
        }
        $this->export->verifyBoth(
            $userId, $adminPassword, $exportPassword,
            'settings.import.sql', $ip
        );
        $parsed = self::parse($sql);
        $format = $parsed['format'];
        $tables = $parsed['tables'];
        $this->db->beginTransaction();
        try {
            $report = $format === 'encrypted'
                ? $this->importRaw($tables, $mode, $userId)
                : $this->importPlain($tables, $mode, $userId);
            $this->audit->log(
                $userId, 'settings.import.sql', 'database', null, $ip,
                'ok'
            );
            $this->db->commit();
        } catch (\Throwable $e) {
            if ($this->db->inTransaction()) {
                $this->db->rollBack();
            }
            if ($e instanceof DomainException) {
                throw $e;
            }
            throw new DomainException('E_IMPORT');
        }
        $report['format'] = $format;
        $report['mode'] = $mode;
        return $report;
    }

    // ---------------- strict SQL parser ----------------

    /**
     * Parse only our export grammar. Anything else (DROP, UPDATE,
     * subqueries, functions, unknown tables/columns) is rejected.
     * @return array{format: string,
     *   tables: array<string, list<array<string, mixed>>>}
     */
    public static function parse(string $sql): array
    {
        $format = null;
        if (preg_match('/MRS-FORMAT:\s*(decrypted|encrypted)-v1/',
            $sql, $m) === 1) {
            $format = $m[1];
        }
        $statements = self::splitStatements($sql);
        $tables = [];
        $total = 0;
        foreach ($statements as $stmt) {
            $s = trim($stmt);
            if ($s === '') {
                continue;
            }
            if (preg_match('/^SET NAMES utf8mb4$/i', $s) === 1) {
                continue;
            }
            if (preg_match(
                '/^CREATE TABLE IF NOT EXISTS `([a-z_]+)`\s*\(.*\)$/is',
                $s, $m) === 1) {
                if (!isset(self::PLAIN[$m[1]])
                    && !isset(self::RAW[$m[1]])) {
                    throw new DomainException('E_IMPORT');
                }
                continue;
            }
            if (preg_match(
                '/^INSERT INTO `([a-z_]+)`\s*\(([^)]*)\)\s*VALUES\s*(.+)$/is',
                $s, $m) !== 1) {
                throw new DomainException('E_IMPORT');
            }
            $table = $m[1];
            $columns = array_map(
                static fn (string $c): string =>
                    trim($c, " \t\n\r`"),
                explode(',', $m[2])
            );
            foreach ($columns as $col) {
                if (preg_match('/^[a-z0-9_]+$/', $col) !== 1) {
                    throw new DomainException('E_IMPORT');
                }
            }
            if (count($columns) !== count(array_unique($columns))) {
                throw new DomainException('E_IMPORT');
            }
            $isPlain = isset(self::PLAIN[$table])
                && array_diff($columns, self::PLAIN[$table]) === [];
            $isRaw = isset(self::RAW[$table])
                && array_diff($columns, self::RAW[$table]) === [];
            if (!$isPlain && !$isRaw) {
                throw new DomainException('E_IMPORT');
            }
            $rowFormat = $isRaw && !$isPlain ? 'encrypted' : 'decrypted';
            // audit_log/users/company ids overlap both formats;
            // only decisive columns set the format.
            $decisive = array_intersect($columns, [
                'full_name', 'name', 'amount_fils', 'title',
                'full_name_enc', 'name_enc', 'amount_fils_enc',
                'title_enc', 'pw_hash', 'wrapped_dek', 'token_idx',
            ]);
            if ($decisive !== []) {
                if ($format !== null && $format !== $rowFormat) {
                    throw new DomainException('E_IMPORT');
                }
                $format = $rowFormat;
            }
            foreach (self::parseValueTuples($m[3]) as $values) {
                if (count($values) !== count($columns)) {
                    throw new DomainException('E_IMPORT');
                }
                $tables[$table][] = array_combine($columns, $values);
                if (++$total > self::MAX_ROWS) {
                    throw new DomainException('E_IMPORT');
                }
            }
        }
        if ($tables === []) {
            throw new DomainException('E_IMPORT');
        }
        return ['format' => $format ?? 'decrypted', 'tables' => $tables];
    }

    /** @return list<string> statements without trailing semicolons */
    private static function splitStatements(string $sql): array
    {
        $out = [];
        $buf = '';
        $len = strlen($sql);
        $inString = false;
        for ($i = 0; $i < $len; $i++) {
            $ch = $sql[$i];
            if ($inString) {
                $buf .= $ch;
                if ($ch === '\\' && $i + 1 < $len) {
                    $buf .= $sql[++$i];
                } elseif ($ch === "'") {
                    if ($i + 1 < $len && $sql[$i + 1] === "'") {
                        $buf .= $sql[++$i];
                    } else {
                        $inString = false;
                    }
                }
                continue;
            }
            if ($ch === "'") {
                $inString = true;
                $buf .= $ch;
                continue;
            }
            // Line comments outside strings.
            if ($ch === '-' && $i + 1 < $len && $sql[$i + 1] === '-') {
                while ($i < $len && $sql[$i] !== "\n") {
                    $i++;
                }
                $buf .= "\n";
                continue;
            }
            if ($ch === ';') {
                $out[] = $buf;
                $buf = '';
                continue;
            }
            $buf .= $ch;
        }
        if ($inString) {
            throw new DomainException('E_IMPORT');
        }
        if (trim($buf) !== '') {
            $out[] = $buf;
        }
        return $out;
    }

    /**
     * @return list<list<mixed>> tuples of NULL|int|string values;
     *         X'hex' becomes ['__bin' => raw bytes]
     */
    private static function parseValueTuples(string $text): array
    {
        $tuples = [];
        $pos = 0;
        $len = strlen($text);
        $skipWs = static function () use (&$pos, $text, $len): void {
            while ($pos < $len && ctype_space($text[$pos])) {
                $pos++;
            }
        };
        $skipWs();
        while ($pos < $len) {
            if ($text[$pos] !== '(') {
                throw new DomainException('E_IMPORT');
            }
            $pos++;
            $values = [];
            while (true) {
                $skipWs();
                if ($pos >= $len) {
                    throw new DomainException('E_IMPORT');
                }
                $ch = $text[$pos];
                if ($ch === "'") {
                    $values[] = self::parseString($text, $pos);
                } elseif (($ch === 'X' || $ch === 'x')
                    && $pos + 1 < $len && $text[$pos + 1] === "'") {
                    $pos++;
                    $hex = self::parseString($text, $pos);
                    if (preg_match('/^[0-9a-fA-F]*$/', $hex) !== 1
                        || strlen($hex) % 2 !== 0) {
                        throw new DomainException('E_IMPORT');
                    }
                    $values[] = ['__bin' => (string) hex2bin($hex)];
                } elseif (preg_match(
                    '/\GNULL\b/i', $text, $mm, 0, $pos) === 1) {
                    $values[] = null;
                    $pos += 4;
                } elseif (preg_match(
                    '/\G-?\d+/', $text, $mm, 0, $pos) === 1) {
                    $values[] = (int) $mm[0];
                    $pos += strlen($mm[0]);
                } else {
                    throw new DomainException('E_IMPORT');
                }
                $skipWs();
                if ($pos < $len && $text[$pos] === ',') {
                    $pos++;
                    continue;
                }
                if ($pos < $len && $text[$pos] === ')') {
                    $pos++;
                    break;
                }
                throw new DomainException('E_IMPORT');
            }
            $tuples[] = $values;
            $skipWs();
            if ($pos < $len && $text[$pos] === ',') {
                $pos++;
                $skipWs();
                continue;
            }
            break;
        }
        $skipWs();
        if ($pos !== $len || $tuples === []) {
            throw new DomainException('E_IMPORT');
        }
        return $tuples;
    }

    private static function parseString(string $text, int &$pos): string
    {
        $len = strlen($text);
        $pos++; // opening quote
        $out = '';
        while ($pos < $len) {
            $ch = $text[$pos];
            if ($ch === '\\' && $pos + 1 < $len) {
                $next = $text[$pos + 1];
                $out .= match ($next) {
                    'n' => "\n", 'r' => "\r", 't' => "\t",
                    '0' => "\0", default => $next,
                };
                $pos += 2;
                continue;
            }
            if ($ch === "'") {
                if ($pos + 1 < $len && $text[$pos + 1] === "'") {
                    $out .= "'";
                    $pos += 2;
                    continue;
                }
                $pos++;
                return $out;
            }
            $out .= $ch;
            $pos++;
        }
        throw new DomainException('E_IMPORT');
    }

    // ---------------- decrypted import ----------------

    /**
     * @param array<string, list<array<string, mixed>>> $t
     * @return array<string, mixed>
     */
    private function importPlain(array $t, string $mode, int $actorId): array
    {
        $report = ['companies' => 0, 'labour' => 0, 'payments' => 0,
            'files' => 0, 'users_created_disabled' => 0,
            'skipped_duplicates' => 0, 'missing_files' => 0,
            'audit_rows_skipped' => count($t['audit_log'] ?? [])];
        if ($mode === 'replace') {
            $this->deleteDataTables();
        }
        $userMap = $this->importPlainUsers(
            $t['users'] ?? [], $actorId, $report);
        $companyMap = [];
        $existingCompanyNames = $this->existingCompanyNames();
        foreach ($t['company'] ?? [] as $row) {
            $pid = self::publicId($row);
            $name = self::reqText($row, 'name', 200);
            $existing = $this->idByPublicId('company', $pid)
                ?? ($existingCompanyNames[
                    BlindIndex::normalizeText($name)] ?? null);
            if ($existing !== null) {
                $companyMap[(int) $row['id']] = $existing;
                $report['skipped_duplicates']++;
                continue;
            }
            $id = $this->insertRow('company', [
                'id' => $mode === 'replace' ? (int) $row['id'] : null,
                'public_id' => PublicId::hexToBinary($pid),
                'name_enc' => $this->enc('company', 'name_enc', $pid, $name),
                'owner_name_enc' => $this->enc(
                    'company', 'owner_name_enc', $pid,
                    self::text($row, 'owner_name', 200) ?? ''),
                'extra_enc' => ($v = self::text($row, 'extra', 2000)) === null
                    ? null
                    : $this->enc('company', 'extra_enc', $pid, $v),
                'key_version' => $this->kms->currentVersion(),
                'created_at' => self::dateTime($row, 'created_at'),
                'updated_at' => self::dateTime($row, 'updated_at'),
                'archived_at' => self::dateTime($row, 'archived_at', true),
            ]);
            $companyMap[(int) $row['id']] = $id;
            $existingCompanyNames[BlindIndex::normalizeText($name)] = $id;
            $report['companies']++;
        }
        $labourMap = [];
        foreach ($t['labour'] ?? [] as $row) {
            $pid = self::publicId($row);
            $passport = self::reqText($row, 'passport', 64);
            $eid = self::text($row, 'eid', 64);
            $existing = $this->idByPublicId('labour', $pid)
                ?? $this->labourByIndex('passport_idx',
                    $this->index->indexId($passport))
                ?? ($eid === null ? null : $this->labourByIndex(
                    'eid_idx', $this->index->indexId($eid)));
            if ($existing !== null) {
                $labourMap[(int) $row['id']] = $existing;
                $report['skipped_duplicates']++;
                continue;
            }
            $fullName = self::reqText($row, 'full_name', 200);
            $country = self::reqText($row, 'country', 100);
            $site = self::text($row, 'site', 200) ?? '';
            $contact1 = self::text($row, 'contact1', 40);
            $contact2 = self::text($row, 'contact2', 40);
            $companyOld = $row['company_id'] ?? null;
            $id = $this->insertRow('labour', [
                'id' => $mode === 'replace' ? (int) $row['id'] : null,
                'public_id' => PublicId::hexToBinary($pid),
                'company_id' => $companyOld === null
                    ? null : ($companyMap[(int) $companyOld]
                        ?? throw new DomainException('E_IMPORT')),
                'full_name_enc' => $this->enc(
                    'labour', 'full_name_enc', $pid, $fullName),
                'name_full_idx' => $this->index->indexText($fullName),
                'country_enc' => $this->enc(
                    'labour', 'country_enc', $pid, $country),
                'country_idx' => $this->index->indexText($country),
                'passport_enc' => $this->enc(
                    'labour', 'passport_enc', $pid, $passport),
                'passport_idx' => $this->index->indexId($passport),
                'eid_enc' => $eid === null ? null : $this->enc(
                    'labour', 'eid_enc', $pid, $eid),
                'eid_idx' => $eid === null
                    ? null : $this->index->indexId($eid),
                'site_enc' => $this->enc('labour', 'site_enc', $pid, $site),
                'site_idx' => $this->index->indexText($site),
                'contact1_enc' => $contact1 === null ? null : $this->enc(
                    'labour', 'contact1_enc', $pid, $contact1),
                'contact1_idx' => $contact1 === null
                    ? null : $this->index->indexPhone($contact1),
                'contact2_enc' => $contact2 === null ? null : $this->enc(
                    'labour', 'contact2_enc', $pid, $contact2),
                'contact2_idx' => $contact2 === null
                    ? null : $this->index->indexPhone($contact2),
                'key_version' => $this->kms->currentVersion(),
                'created_by' => $userMap[(int) ($row['created_by'] ?? 0)]
                    ?? $actorId,
                'created_at' => self::dateTime($row, 'created_at'),
                'updated_at' => self::dateTime($row, 'updated_at'),
                'deleted_at' => self::dateTime($row, 'deleted_at', true),
            ]);
            $tokenStmt = $this->db->prepare(
                'INSERT INTO labour_name_tokens (labour_id, token_idx)
                 VALUES (:id, :idx)');
            foreach ($this->index->nameTokenIndexes($fullName) as $idx) {
                $tokenStmt->bindValue(':id', $id, PDO::PARAM_INT);
                Db::bindBlob($tokenStmt, ':idx', $idx);
                $tokenStmt->execute();
            }
            $labourMap[(int) $row['id']] = $id;
            $report['labour']++;
        }
        // Files before payments so proof_file_id can be remapped.
        $fileMap = [];
        foreach ($t['files'] ?? [] as $row) {
            $pid = self::publicId($row);
            $existing = $this->idByPublicId('files', $pid);
            if ($existing !== null) {
                $fileMap[(int) $row['id']] = $existing;
                $report['skipped_duplicates']++;
                continue;
            }
            $ownerType = self::reqText($row, 'owner_type', 20);
            if (!in_array($ownerType,
                ['labour', 'company', 'payment', 'staged'], true)) {
                throw new DomainException('E_IMPORT');
            }
            $ownerOld = (int) ($row['owner_id'] ?? 0);
            $ownerId = match ($ownerType) {
                'labour' => $labourMap[$ownerOld] ?? null,
                'company' => $companyMap[$ownerOld] ?? null,
                default => $ownerOld,
            };
            if ($ownerId === null) {
                throw new DomainException('E_IMPORT');
            }
            $docType = self::reqText($row, 'doc_type', 30);
            $mime = self::reqText($row, 'mime', 60);
            if (!in_array($docType, ['passport', 'id', 'picture',
                    'payment_proof', 'ejari', 'trade_licence', 'other'],
                    true)
                || !in_array($mime, ['application/pdf', 'image/jpeg',
                    'image/png', 'image/webp'], true)) {
                throw new DomainException('E_IMPORT');
            }
            $relPath = self::reqText($row, 'rel_path', 200);
            if (str_contains($relPath, '..')
                || str_starts_with($relPath, '/')) {
                throw new DomainException('E_IMPORT');
            }
            $id = $this->insertRow('files', [
                'id' => $mode === 'replace' ? (int) $row['id'] : null,
                'public_id' => PublicId::hexToBinary($pid),
                'owner_type' => $ownerType,
                'owner_id' => $ownerId,
                'doc_type' => $docType,
                'title_enc' => $this->enc('files', 'title_enc', $pid,
                    self::text($row, 'title', 120) ?? 'Document'),
                'mime' => $mime,
                'size_bytes' => max(0, (int) ($row['size_bytes'] ?? 0)),
                'rel_path' => $relPath,
                // Blob is not in the SQL; empty wrapped DEK marks
                // metadata-only until Re-upload replaces it.
                'wrapped_dek' => '',
                'key_version' => $this->kms->currentVersion(),
                'expires_on' => self::date($row, 'expires_on', true),
                'created_by' => $userMap[(int) ($row['created_by'] ?? 0)]
                    ?? $actorId,
                'created_at' => self::dateTime($row, 'created_at'),
                'deleted_at' => self::dateTime($row, 'deleted_at', true),
            ]);
            $fileMap[(int) $row['id']] = $id;
            $report['files']++;
            if ($this->storageDir === null
                || !is_file($this->storageDir . '/' . $relPath)) {
                $report['missing_files']++;
            }
        }
        foreach ($t['payments'] ?? [] as $row) {
            $pid = self::publicId($row);
            if ($this->idByPublicId('payments', $pid) !== null) {
                $report['skipped_duplicates']++;
                continue;
            }
            $labourId = $labourMap[(int) ($row['labour_id'] ?? 0)]
                ?? throw new DomainException('E_IMPORT');
            $amount = $row['amount_fils'] ?? null;
            if (!is_int($amount) && !(is_string($amount)
                && preg_match('/^-?\d+$/', $amount) === 1)) {
                throw new DomainException('E_IMPORT');
            }
            $status = self::text($row, 'status', 20) ?? 'posted';
            if (!in_array($status, ['posted', 'voided'], true)) {
                throw new DomainException('E_IMPORT');
            }
            $proofOld = $row['proof_file_id'] ?? null;
            $this->insertRow('payments', [
                'id' => $mode === 'replace' ? (int) $row['id'] : null,
                'public_id' => PublicId::hexToBinary($pid),
                'labour_id' => $labourId,
                'amount_fils_enc' => $this->enc(
                    'payments', 'amount_fils_enc', $pid, (string) $amount),
                'description_enc' => $this->enc(
                    'payments', 'description_enc', $pid,
                    self::text($row, 'description', 500) ?? ''),
                'paid_on' => self::date($row, 'paid_on'),
                'proof_file_id' => $proofOld === null
                    ? null : ($fileMap[(int) $proofOld] ?? null),
                'status' => $status,
                'void_reason_enc' => ($v = self::text(
                    $row, 'void_reason', 500)) === null
                    ? null
                    : $this->enc('payments', 'void_reason_enc', $pid, $v),
                'key_version' => $this->kms->currentVersion(),
                'created_by' => $userMap[(int) ($row['created_by'] ?? 0)]
                    ?? $actorId,
                'created_at' => self::dateTime($row, 'created_at'),
                'updated_at' => self::dateTime($row, 'updated_at', true),
                'deleted_at' => self::dateTime($row, 'deleted_at', true),
            ]);
            $report['payments']++;
        }
        // Payment-owned proof files point at old payment ids in
        // merge mode; remap via payments already present is not
        // needed for proof_file_id links, which were remapped.
        return $report;
    }

    /**
     * @param list<array<string, mixed>> $rows
     * @param array<string, mixed> $report
     * @return array<int, int> old user id => current user id
     */
    private function importPlainUsers(
        array $rows,
        int $actorId,
        array &$report
    ): array {
        $map = [];
        foreach ($rows as $row) {
            $username = self::reqText($row, 'username', 40);
            if (preg_match('/^[A-Za-z0-9_.\-]{1,40}$/', $username) !== 1) {
                throw new DomainException('E_IMPORT');
            }
            $stmt = $this->db->prepare(
                'SELECT id FROM users WHERE username = :u');
            $stmt->execute([':u' => $username]);
            $existing = $stmt->fetchColumn();
            if ($existing !== false) {
                $map[(int) $row['id']] = (int) $existing;
                continue;
            }
            $role = self::text($row, 'role', 20) ?? 'viewer';
            if (!in_array($role,
                ['admin', 'manager', 'accountant', 'viewer'], true)) {
                throw new DomainException('E_IMPORT');
            }
            $pid = self::publicId($row);
            if ($this->idByPublicId('users', $pid) !== null) {
                $pid = PublicId::generateHex();
            }
            $id = $this->insertRow('users', [
                'id' => null,
                'public_id' => PublicId::hexToBinary($pid),
                'username' => $username,
                // Unusable random password; admin resets to enable.
                'pw_hash' => $this->passwords->hash(
                    bin2hex(random_bytes(24))),
                'totp_secret_enc' => $this->enc(
                    'users', 'totp_secret_enc', $pid, random_bytes(20)),
                'recovery_hashes_enc' => $this->enc(
                    'users', 'recovery_hashes_enc', $pid, '[]'),
                'role' => $role,
                'status' => 'disabled',
                'failed_attempts' => 0,
                'locked_until' => null,
                'totp_last_step' => 0,
                'key_version' => $this->kms->currentVersion(),
                'created_at' => self::dateTime($row, 'created_at'),
                'updated_at' => self::dateTime($row, 'updated_at'),
            ]);
            $map[(int) $row['id']] = $id;
            $report['users_created_disabled']++;
        }
        return $map;
    }

    // ---------------- encrypted import ----------------

    /**
     * @param array<string, list<array<string, mixed>>> $t
     * @return array<string, mixed>
     */
    private function importRaw(array $t, string $mode, int $actorId): array
    {
        $report = ['companies' => 0, 'labour' => 0, 'payments' => 0,
            'files' => 0, 'users' => 0, 'skipped_duplicates' => 0,
            'missing_files' => 0, 'audit_rows' => 0,
            'warning' => 'Encrypted rows only decrypt with the '
                . 'original master.key.'];
        if ($mode === 'replace') {
            $this->deleteDataTables();
            $this->db->exec('DELETE FROM audit_log');
            // Other users are replaced; the current admin and his
            // session are always preserved.
            $this->db->prepare(
                'DELETE FROM sessions WHERE user_id <> :id')
                ->execute([':id' => $actorId]);
            $this->db->prepare(
                'DELETE FROM enrolment_tokens WHERE user_id <> :id')
                ->execute([':id' => $actorId]);
            $this->db->prepare('DELETE FROM users WHERE id <> :id')
                ->execute([':id' => $actorId]);
        }
        $order = ['users', 'company', 'labour', 'labour_name_tokens',
            'payments', 'files'];
        $counts = ['users' => 'users', 'company' => 'companies',
            'labour' => 'labour', 'payments' => 'payments',
            'files' => 'files'];
        foreach ($order as $table) {
            foreach ($t[$table] ?? [] as $row) {
                $values = [];
                foreach (self::RAW[$table] as $col) {
                    if (!array_key_exists($col, $row)) {
                        continue;
                    }
                    $values[$col] = self::rawValue($col, $row[$col]);
                }
                if ($table === 'users'
                    && ((int) ($values['id'] ?? 0) === $actorId
                        || $this->usernameExists(
                            (string) ($values['username'] ?? '')))) {
                    $report['skipped_duplicates']++;
                    continue;
                }
                if ($mode === 'merge' && $table !== 'labour_name_tokens'
                    && isset($values['public_id'])
                    && $this->idByPublicId(
                        $table,
                        bin2hex((string) $values['public_id'])) !== null) {
                    $report['skipped_duplicates']++;
                    continue;
                }
                if ($mode === 'merge'
                    && $table === 'labour_name_tokens') {
                    $check = $this->db->prepare(
                        'SELECT COUNT(*) FROM labour_name_tokens
                         WHERE labour_id = :id AND token_idx = :idx');
                    $check->bindValue(
                        ':id', (int) $values['labour_id'],
                        PDO::PARAM_INT);
                    Db::bindBlob($check, ':idx',
                        (string) $values['token_idx']);
                    $check->execute();
                    if ((int) $check->fetchColumn() > 0) {
                        $report['skipped_duplicates']++;
                        continue;
                    }
                }
                $this->insertRow($table, $values);
                if (isset($counts[$table])) {
                    $report[$counts[$table]]++;
                }
                if ($table === 'files'
                    && ($this->storageDir === null || !is_file(
                        $this->storageDir . '/'
                        . (string) ($values['rel_path'] ?? '')))) {
                    $report['missing_files']++;
                }
            }
        }
        if ($mode === 'replace') {
            foreach ($t['audit_log'] ?? [] as $row) {
                $values = [];
                foreach (self::RAW['audit_log'] as $col) {
                    if (array_key_exists($col, $row)) {
                        $values[$col] = self::rawValue($col, $row[$col]);
                    }
                }
                // actor_id kept exactly as exported: changing it
                // would break the audit hash chain. audit_log has
                // no FK on actor_id by design.
                $this->insertRow('audit_log', $values);
                $report['audit_rows']++;
            }
            foreach ($t['audit_chain_head'] ?? [] as $row) {
                $stmt = $this->db->prepare(
                    'UPDATE audit_chain_head SET last_hash = :h
                     WHERE id = 1');
                Db::bindBlob($stmt, ':h',
                    self::rawValue('last_hash', $row['last_hash'] ?? null));
                $stmt->execute();
            }
            foreach ($t['app_settings'] ?? [] as $row) {
                $key = (string) ($row['setting_key'] ?? '');
                if ($key !== 'export_password_hash') {
                    continue;
                }
                $this->db->prepare(
                    'DELETE FROM app_settings WHERE setting_key = :k')
                    ->execute([':k' => $key]);
                $this->insertRow('app_settings', [
                    'setting_key' => $key,
                    'setting_value' => (string) $row['setting_value'],
                    'updated_at' => $row['updated_at'] ?? null,
                ]);
                $report['export_password_restored'] = true;
            }
        }
        return $report;
    }

    // ---------------- helpers ----------------

    private function deleteDataTables(): void
    {
        foreach (['files', 'payments', 'labour_name_tokens',
                  'labour', 'company'] as $table) {
            $this->db->exec(sprintf('DELETE FROM `%s`', $table));
        }
        try {
            $this->db->exec('DELETE FROM labour_search_tokens');
        } catch (\Throwable) {
            // table arrives via SchemaUpgrade; backfill rebuilds
        }
    }

    /**
     * Insert whitelisted columns only. Null 'id' = auto-increment.
     * @param array<string, mixed> $values
     */
    private function insertRow(string $table, array $values): int
    {
        $allowed = array_merge(
            self::PLAIN[$table] ?? [], self::RAW[$table] ?? [],
            ['name_enc', 'owner_name_enc', 'extra_enc', 'full_name_enc',
             'name_full_idx', 'country_enc', 'country_idx',
             'passport_enc', 'passport_idx', 'eid_enc', 'eid_idx',
             'site_enc', 'site_idx', 'contact1_enc', 'contact1_idx',
             'contact2_enc', 'contact2_idx', 'amount_fils_enc',
             'description_enc', 'void_reason_enc', 'title_enc',
             'wrapped_dek', 'key_version', 'pw_hash',
             'totp_secret_enc', 'recovery_hashes_enc',
             'failed_attempts', 'locked_until', 'totp_last_step']
        );
        $cols = [];
        foreach ($values as $col => $value) {
            if ($col === 'id' && $value === null) {
                continue;
            }
            if (!in_array($col, $allowed, true)) {
                throw new DomainException('E_IMPORT');
            }
            $cols[] = $col;
        }
        $placeholders = array_map(
            static fn (string $c): string => ':' . $c, $cols);
        $sql = sprintf(
            'INSERT INTO `%s` (`%s`) VALUES (%s)',
            $table,
            implode('`, `', $cols),
            implode(', ', $placeholders)
        );
        $stmt = $this->db->prepare($sql);
        foreach ($cols as $col) {
            $value = $values[$col];
            if ($value === null) {
                $stmt->bindValue(':' . $col, null, PDO::PARAM_NULL);
            } elseif (is_int($value)) {
                $stmt->bindValue(':' . $col, $value, PDO::PARAM_INT);
            } elseif (in_array($col, self::BINARY, true)) {
                Db::bindBlob($stmt, ':' . $col, (string) $value);
            } else {
                $stmt->bindValue(':' . $col, (string) $value);
            }
        }
        $stmt->execute();
        return (int) $this->db->lastInsertId();
    }

    private function enc(
        string $table,
        string $column,
        string $pid,
        string $plain
    ): string {
        return $this->fields->encrypt(
            $plain, FieldCipher::aad($table, $column, $pid));
    }

    private function idByPublicId(string $table, string $pidHex): ?int
    {
        if (!PublicId::isValidHex($pidHex)) {
            return null;
        }
        $stmt = $this->db->prepare(sprintf(
            'SELECT id FROM `%s` WHERE public_id = :pid', $table));
        Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($pidHex));
        $stmt->execute();
        $id = $stmt->fetchColumn();
        return $id === false ? null : (int) $id;
    }

    private function labourByIndex(string $column, string $idx): ?int
    {
        $stmt = $this->db->prepare(sprintf(
            'SELECT id FROM labour WHERE `%s` = :idx', $column));
        Db::bindBlob($stmt, ':idx', $idx);
        $stmt->execute();
        $id = $stmt->fetchColumn();
        return $id === false ? null : (int) $id;
    }

    /** @return array<string, int> normalized name => company id */
    private function existingCompanyNames(): array
    {
        $out = [];
        $rows = $this->db->query(
            'SELECT id, public_id, name_enc, key_version FROM company'
        )->fetchAll();
        foreach ($rows as $row) {
            try {
                $pid = PublicId::binaryToHex((string) $row['public_id']);
                $name = $this->fields->decrypt(
                    (string) $row['name_enc'],
                    FieldCipher::aad('company', 'name_enc', $pid),
                    (int) $row['key_version']);
                $out[BlindIndex::normalizeText($name)] = (int) $row['id'];
            } catch (\Throwable) {
                // Undecryptable (different master.key): cannot match.
            }
        }
        return $out;
    }

    private function usernameExists(string $username): bool
    {
        $stmt = $this->db->prepare(
            'SELECT COUNT(*) FROM users WHERE username = :u');
        $stmt->execute([':u' => $username]);
        return (int) $stmt->fetchColumn() > 0;
    }

    private function userIdExists(int $id): bool
    {
        $stmt = $this->db->prepare(
            'SELECT COUNT(*) FROM users WHERE id = :id');
        $stmt->execute([':id' => $id]);
        return (int) $stmt->fetchColumn() > 0;
    }

    private static function rawValue(string $column, mixed $value): mixed
    {
        if (is_array($value) && isset($value['__bin'])) {
            return (string) $value['__bin'];
        }
        if ($value === null || is_int($value)) {
            return $value;
        }
        $s = (string) $value;
        if (strlen($s) > 8192) {
            throw new DomainException('E_IMPORT');
        }
        return $s;
    }

    /** @param array<string, mixed> $row */
    private static function publicId(array $row): string
    {
        $pid = strtolower((string) ($row['public_id'] ?? ''));
        if (!PublicId::isValidHex($pid)) {
            throw new DomainException('E_IMPORT');
        }
        return $pid;
    }

    /** @param array<string, mixed> $row */
    private static function text(
        array $row,
        string $key,
        int $max
    ): ?string {
        $value = $row[$key] ?? null;
        if ($value === null || $value === '') {
            return null;
        }
        if (!is_string($value) && !is_int($value)) {
            throw new DomainException('E_IMPORT');
        }
        $s = (string) $value;
        if (mb_strlen($s, 'UTF-8') > $max) {
            throw new DomainException('E_IMPORT');
        }
        return $s;
    }

    /** @param array<string, mixed> $row */
    private static function reqText(
        array $row,
        string $key,
        int $max
    ): string {
        return self::text($row, $key, $max)
            ?? throw new DomainException('E_IMPORT');
    }

    /** @param array<string, mixed> $row */
    private static function dateTime(
        array $row,
        string $key,
        bool $nullable = false
    ): ?string {
        $value = $row[$key] ?? null;
        if ($value === null || $value === '') {
            return $nullable ? null : date('Y-m-d H:i:s');
        }
        $s = (string) $value;
        if (preg_match(
            '/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(\.\d+)?$/',
            $s) !== 1) {
            throw new DomainException('E_IMPORT');
        }
        return $s;
    }

    /** @param array<string, mixed> $row */
    private static function date(
        array $row,
        string $key,
        bool $nullable = false
    ): ?string {
        $value = $row[$key] ?? null;
        if ($value === null || $value === '') {
            if ($nullable) {
                return null;
            }
            throw new DomainException('E_IMPORT');
        }
        $s = (string) $value;
        if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $s) !== 1) {
            throw new DomainException('E_IMPORT');
        }
        return $s;
    }
}
