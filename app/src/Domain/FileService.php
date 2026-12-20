<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\FileCipher;
use Mrs\Crypto\Kms;
use Mrs\Crypto\PublicId;
use Mrs\Security\ForbiddenException;
use Mrs\Security\ImageSanitizer;
use Mrs\Security\MalwareScanner;
use Mrs\Security\PdfChecker;
use Mrs\Security\UploadGuard;
use Mrs\Security\UploadRejected;
use PDO;

/**
 * Documents: upload pipeline, encrypted storage, download, delete
 * (SPEC 1 Documents, 5, 7.5, 11). Permission narrowing per owner type
 * happens here on top of the central RBAC matrix (SPEC 9):
 *   labour docs   view admin/manager/viewer, change admin/manager
 *   company docs  view admin/manager, change admin
 *   payment proof view/change admin/manager/accountant (staged first)
 */
final class FileService
{
    /** @var array<string, array<string, mixed>> upload_id => state */
    private array $uploads = [];
    /** @var array<int, int> user_id => bytes uploaded this hour window */
    private array $hourlyBytes = [];
    private int $hourWindowStart = 0;
    private const HOURLY_CAP = 104857600; // 100 MB per user per hour

    public function __construct(
        private PDO $db,
        private Kms $kms,
        private FieldCipher $fields,
        private FileCipher $fileCipher,
        private Audit $audit,
        private LabourService $labour,
        private ImageSanitizer $images,
        private MalwareScanner $scanner,
        private PdfChecker $pdfChecker,
        private string $storageDir,
        private string $tmpDir,
        private string $quarantineDir,
        // Shared hosting: each HTTP request is a fresh process, so
        // upload state must live on disk between begin/chunk/end.
        private bool $persistentUploads = false,
    ) {
    }

    private static function canView(string $role, string $ownerType): bool
    {
        return match ($ownerType) {
            'labour' => in_array($role, ['admin', 'manager', 'viewer'], true),
            'company' => in_array($role, ['admin', 'manager'], true),
            'payment', 'staged' => in_array(
                $role, ['admin', 'manager', 'accountant'], true
            ),
            default => false,
        };
    }

    private static function canChange(string $role, string $ownerType): bool
    {
        return match ($ownerType) {
            'labour' => in_array($role, ['admin', 'manager'], true),
            'company' => $role === 'admin',
            'payment', 'staged' => in_array(
                $role, ['admin', 'manager', 'accountant'], true
            ),
            default => false,
        };
    }

    /**
     * Begin an upload. Owner: labour/company by public id (company
     * also accepts the legacy null/'1' first-company reference), or
     * staged payment proof (owner_public_id null, attached at
     * payment.create). Company documents store the real company
     * internal id as owner_id.
     * @return string upload_id hex
     */
    public function beginUpload(
        int $actorId,
        string $role,
        string $sessionKey,
        string $ownerType,
        ?string $ownerPublicId,
        string $docType,
        int $declaredSize,
        string $declaredName,
        ?string $expiresOn,
        string $ip,
        ?string $title = null,
        ?string $replaceFileId = null
    ): string {
        // v1.1: every document needs a proper human title (e.g.
        // "Passport - front page"), enforced server-side.
        $title = trim((string) preg_replace('/\s+/u', ' ', (string) $title));
        if ($replaceFileId === null
            && ($title === '' || mb_strlen($title) > 120)) {
            throw new DomainException('E_UPLOAD_TITLE');
        }
        $replaceRow = null;
        if ($replaceFileId !== null) {
            $replaceRow = $this->findFile($replaceFileId);
            if ($replaceRow === null
                || $replaceRow['deleted_at'] !== null) {
                throw new DomainException('E_NOT_FOUND');
            }
            // The existing record is authoritative: owner, type,
            // title and expiry are preserved whatever the client
            // sent. This is the missing-file re-upload path.
            $ownerType = (string) $replaceRow['owner_type'];
            $docType = (string) $replaceRow['doc_type'];
            $title = $this->fields->decrypt(
                (string) $replaceRow['title_enc'],
                FieldCipher::aad('files', 'title_enc', $replaceFileId),
                (int) $replaceRow['key_version']
            );
            $expiresOn = $replaceRow['expires_on'];
        }
        $effectiveOwner = $docType === 'payment_proof'
            && $replaceRow === null ? 'staged' : $ownerType;
        if (!self::canChange($role, $effectiveOwner)) {
            $this->audit->log($actorId, 'file.upload', 'file', null, $ip, 'denied');
            throw new ForbiddenException('E_FORBIDDEN');
        }
        $comboOk = match ($effectiveOwner) {
            'labour' => in_array(
                $docType, ['passport', 'id', 'picture', 'other'], true
            ),
            'company' => in_array(
                $docType, ['ejari', 'trade_licence', 'other'], true
            ),
            'staged', 'payment' => $docType === 'payment_proof',
            default => false,
        };
        if (!$comboOk) {
            throw new DomainException('E_UPLOAD_TYPE');
        }
        try {
            $extension = UploadGuard::declaredExtension(
                $declaredName, $docType
            );
        } catch (UploadRejected $e) {
            throw new DomainException($e->errorCode);
        }
        $max = UploadGuard::maxBytes($docType);
        if ($declaredSize < 1) {
            throw new DomainException('E_UPLOAD_INCOMPLETE');
        }
        if ($declaredSize > $max) {
            throw new DomainException('E_UPLOAD_TOO_LARGE');
        }
        // One upload at a time per session, but a NEW begin from
        // the same session supersedes any incomplete earlier
        // attempt. Previously a single failed chunk (network,
        // server error, closed tab) left persistent state that
        // blocked every later upload with E_UPLOAD_BUSY for up
        // to two hours on shared hosting (live report
        // 2026-12-20: PDF upload while saving a record failed,
        // then no document could be uploaded at all).
        foreach (array_keys($this->uploads) as $otherId) {
            if (($this->uploads[$otherId]['session'] ?? null)
                === $sessionKey) {
                $this->abortUpload((string) $otherId);
            }
        }
        if ($this->persistentUploads) {
            foreach (glob($this->tmpDir . '/up-*.json') ?: [] as $file) {
                $other = json_decode((string) @file_get_contents($file), true);
                if (!is_array($other)) {
                    continue;
                }
                $sameSession = hash_equals(
                    (string) ($other['session_hash'] ?? ''),
                    hash('sha256', $sessionKey)
                );
                $stale = (int) ($other['started'] ?? 0)
                    <= time() - 7200;
                if ($sameSession || $stale) {
                    $otherId = substr(basename($file), 3, -5);
                    if (PublicId::isValidHex($otherId)) {
                        $this->abortUpload($otherId);
                    } else {
                        @unlink($file);
                    }
                }
            }
        }
        $ownerId = $actorId;
        $ownerPublicHex = null;
        if ($replaceRow !== null) {
            $ownerId = (int) $replaceRow['owner_id'];
            $ownerPublicHex = $this->ownerPublicId($replaceRow);
        } elseif ($effectiveOwner === 'labour') {
            $ownerId = $ownerPublicId !== null
                ? $this->labour->internalId($ownerPublicId) : null;
            if ($ownerId === null) {
                throw new DomainException('E_NOT_FOUND');
            }
            $ownerPublicHex = $ownerPublicId;
            $count = $replaceRow !== null ? null : $this->db->prepare(
                'SELECT COUNT(*) AS c FROM files
                 WHERE owner_type = :ot AND owner_id = :oid
                   AND doc_type = :dt AND deleted_at IS NULL'
            );
            if ($count !== null) {
                $count->execute([
                    ':ot' => 'labour', ':oid' => $ownerId, ':dt' => $docType,
                ]);
            }
            if ($count !== null && (int) $count->fetch()['c'] >= 20) {
                throw new DomainException('E_UPLOAD_LIMIT');
            }
        } elseif ($effectiveOwner === 'company') {
            // owner_id is the company public_id hex; legacy null/'1'
            // maps to the first company (see CompanyService::resolve).
            $company = CompanyService::resolve(
                $this->db, $ownerPublicId, true
            );
            if ($company === null) {
                throw new DomainException('E_NOT_FOUND');
            }
            $ownerId = $company['id'];
            $ownerPublicHex = $company['public_id'];
        }

        $uploadId = PublicId::generateHex();
        $tmpPath = $this->tmpDir . '/' . $uploadId . '.part';
        $handle = @fopen($tmpPath, 'xb');
        if ($handle === false) {
            throw new DomainException('E_SERVER');
        }
        fclose($handle);
        chmod($tmpPath, 0600);
        $this->uploads[$uploadId] = [
            'session' => $sessionKey,
            'actor' => $actorId,
            'role' => $role,
            'owner_type' => $effectiveOwner,
            'owner_id' => $ownerId,
            'owner_public' => $ownerPublicHex,
            'doc_type' => $docType,
            'declared_size' => $declaredSize,
            'declared_name' => $declaredName,
            'title' => $title,
            'extension' => $extension,
            'expires_on' => $expiresOn,
            'tmp_path' => $tmpPath,
            'received' => 0,
            'next_index' => 0,
            'started' => time(),
            'replace_file_id' => $replaceFileId,
        ];
        $this->saveUploadState($uploadId);
        return $uploadId;
    }

    /** Append one ordered chunk (binary frame payload after the header). */
    public function uploadChunk(
        string $uploadIdHex,
        int $index,
        string $data,
        string $sessionKey
    ): void {
        $state = $this->loadUploadState($uploadIdHex);
        if ($state === null || !$this->sessionMatches($state, $sessionKey)
            || strlen($data) > 65536) {
            throw new DomainException('E_UPLOAD_INCOMPLETE');
        }
        // Idempotent retry: if the previous chunk was stored but
        // its response was lost (network/server hiccup), the
        // client retries the same index. Accept an identical
        // repeat of the last chunk instead of failing the whole
        // upload; a different payload for an old index is an
        // error, never silently appended.
        if ($index === (int) $state['next_index'] - 1
            && isset($state['last_chunk_hash'])
            && hash_equals(
                (string) $state['last_chunk_hash'],
                hash('sha256', $data)
            )) {
            return;
        }
        if ($index !== (int) $state['next_index']) {
            throw new DomainException('E_UPLOAD_INCOMPLETE');
        }
        $received = $state['received'] + strlen($data);
        if ($received > $state['declared_size']
            || $received > UploadGuard::maxBytes($state['doc_type'])) {
            $this->abortUpload($uploadIdHex);
            throw new DomainException('E_UPLOAD_TOO_LARGE');
        }
        if (file_put_contents($state['tmp_path'], $data, FILE_APPEND) === false) {
            $this->abortUpload($uploadIdHex);
            throw new DomainException('E_SERVER');
        }
        $this->uploads[$uploadIdHex]['received'] = $received;
        $this->uploads[$uploadIdHex]['next_index'] = $index + 1;
        $this->uploads[$uploadIdHex]['last_chunk_hash'] =
            hash('sha256', $data);
        $this->saveUploadState($uploadIdHex);
    }

    public function abortUpload(string $uploadIdHex): void
    {
        $state = $this->loadUploadState($uploadIdHex);
        if ($state !== null) {
            @unlink($state['tmp_path']);
            unset($this->uploads[$uploadIdHex]);
        }
        @unlink($this->tmpDir . '/up-' . $uploadIdHex . '.json');
    }

    /** Abort only if the upload belongs to this session. */
    public function abortUploadForSession(
        string $uploadIdHex,
        string $sessionKey
    ): void {
        $state = $this->loadUploadState($uploadIdHex);
        if ($state === null
            || !$this->sessionMatches($state, $sessionKey)) {
            return; // already gone or not ours: nothing to do
        }
        $this->abortUpload($uploadIdHex);
    }

    /**
     * Finish: full validation pipeline, encrypt, store, DB row, audit.
     * @return array<string, mixed> file metadata
     */
    public function endUpload(
        string $uploadIdHex,
        string $sessionKey,
        string $ip
    ): array {
        $state = $this->loadUploadState($uploadIdHex);
        if ($state === null || !$this->sessionMatches($state, $sessionKey)) {
            throw new DomainException('E_NOT_FOUND');
        }
        unset($this->uploads[$uploadIdHex]);
        @unlink($this->tmpDir . '/up-' . $uploadIdHex . '.json');
        $tmpPath = $state['tmp_path'];
        $cleanPath = null;
        try {
            if ($state['received'] !== $state['declared_size']) {
                throw new UploadRejected('size mismatch');
            }
            $this->checkHourlyCap($state['actor'], $state['received']);
            $mime = UploadGuard::detectMime($tmpPath, $state['extension']);
            $sourcePath = $tmpPath;
            if (str_starts_with($mime, 'image/')) {
                UploadGuard::imageDimensions($tmpPath);
                $cleanPath = $this->images->reencode($tmpPath, $mime);
                $sourcePath = $cleanPath;
                // Re-encoded output must still be the same real type.
                UploadGuard::detectMime($sourcePath, $state['extension']);
            } else {
                UploadGuard::assertPdfSafe($tmpPath);
                $this->pdfChecker->check($tmpPath);
            }
            try {
                $this->scanner->assertClean($sourcePath);
            } catch (UploadRejected $e) {
                if (str_contains($e->getMessage(), 'malware detected')) {
                    @rename(
                        $tmpPath,
                        $this->quarantineDir . '/' . $uploadIdHex . '.bin'
                    );
                }
                throw $e;
            }

            $replaceFileId = $state['replace_file_id'] ?? null;
            $replaceRow = null;
            if (is_string($replaceFileId) && $replaceFileId !== '') {
                $replaceRow = $this->findFile($replaceFileId);
                if ($replaceRow === null
                    || $replaceRow['deleted_at'] !== null
                    || !self::canChange(
                        (string) $state['role'],
                        (string) $replaceRow['owner_type']
                    )) {
                    throw new DomainException('E_NOT_FOUND');
                }
            } else {
                $replaceFileId = null;
            }
            $fileId = $replaceFileId ?? PublicId::generateHex();
            $relPath = $this->relativePath(
                $state['owner_type'],
                $state['owner_public'],
                $state['doc_type'],
                $fileId
            );
            $absPath = $this->storageDir . '/' . $relPath;
            $dir = dirname($absPath);
            if (!is_dir($dir) && !mkdir($dir, 0700, true)) {
                throw new DomainException('E_SERVER');
            }
            $realDir = realpath($dir);
            $realStorage = realpath($this->storageDir);
            if ($realDir === false || $realStorage === false
                || !str_starts_with($realDir, $realStorage)) {
                throw new DomainException('E_SERVER');
            }

            $dek = FileCipher::generateDek();
            // Replace writes beside the target first, so a failed
            // validation/DB write never destroys an existing blob.
            $writePath = $replaceRow !== null
                ? $absPath . '.replace-' . bin2hex(random_bytes(6))
                : $absPath;
            $in = fopen($sourcePath, 'rb');
            $out = fopen($writePath, 'xb');
            if ($in === false || $out === false) {
                throw new DomainException('E_SERVER');
            }
            try {
                $this->fileCipher->encryptStream($in, $out, $dek);
            } finally {
                fclose($in);
                fclose($out);
            }
            chmod($writePath, 0600);
            $size = (int) filesize($sourcePath);

            try {
                if ($replaceRow !== null) {
                    $stmt = $this->db->prepare(
                        'UPDATE files SET mime = :mime, '
                        . 'size_bytes = :size, rel_path = :rel, '
                        . 'wrapped_dek = :dek, key_version = :kv '
                        . 'WHERE id = :id AND deleted_at IS NULL'
                    );
                    $stmt->bindValue(':mime', $mime);
                    $stmt->bindValue(':size', $size, PDO::PARAM_INT);
                    $stmt->bindValue(':rel', $relPath);
                    Db::bindBlob(
                        $stmt, ':dek',
                        $this->fileCipher->wrapDek($dek, $fileId)
                    );
                    $stmt->bindValue(
                        ':kv', $this->kms->currentVersion(),
                        PDO::PARAM_INT
                    );
                    $stmt->bindValue(
                        ':id', (int) $replaceRow['id'], PDO::PARAM_INT
                    );
                    $stmt->execute();
                    if ($stmt->rowCount() < 1) {
                        throw new DomainException('E_NOT_FOUND');
                    }
                    if (!@rename($writePath, $absPath)) {
                        // Put the old metadata back; the old blob
                        // (if any) was never touched.
                        $restore = $this->db->prepare(
                            'UPDATE files SET mime = :mime, '
                            . 'size_bytes = :size, rel_path = :rel, '
                            . 'wrapped_dek = :dek, '
                            . 'key_version = :kv WHERE id = :id'
                        );
                        $restore->bindValue(
                            ':mime', (string) $replaceRow['mime']
                        );
                        $restore->bindValue(
                            ':size', (int) $replaceRow['size_bytes'],
                            PDO::PARAM_INT
                        );
                        $restore->bindValue(
                            ':rel', (string) $replaceRow['rel_path']
                        );
                        Db::bindBlob(
                            $restore, ':dek',
                            (string) $replaceRow['wrapped_dek']
                        );
                        $restore->bindValue(
                            ':kv', (int) $replaceRow['key_version'],
                            PDO::PARAM_INT
                        );
                        $restore->bindValue(
                            ':id', (int) $replaceRow['id'],
                            PDO::PARAM_INT
                        );
                        $restore->execute();
                        throw new DomainException('E_SERVER');
                    }
                    chmod($absPath, 0600);
                    $oldRel = (string) $replaceRow['rel_path'];
                    if ($oldRel !== $relPath
                        && !str_contains($oldRel, '..')) {
                        @unlink($this->storageDir . '/' . $oldRel);
                    }
                } else {
                $stmt = $this->db->prepare(
                    'INSERT INTO files
                     (public_id, owner_type, owner_id, doc_type, title_enc,
                      mime, size_bytes, rel_path, wrapped_dek, key_version,
                      expires_on, created_by, created_at, deleted_at)
                     VALUES (:pid, :ot, :oid, :dt, :title, :mime, :size,
                             :rel, :dek, :kv, :exp, :actor, :now, NULL)'
                );
                Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($fileId));
                $stmt->bindValue(':ot', $state['owner_type']);
                $stmt->bindValue(':oid', $state['owner_id'], PDO::PARAM_INT);
                $stmt->bindValue(':dt', $state['doc_type']);
                Db::bindBlob($stmt, ':title', $this->fields->encrypt(
                    $state['title'],
                    FieldCipher::aad('files', 'title_enc', $fileId)
                ));
                $stmt->bindValue(':mime', $mime);
                $stmt->bindValue(':size', $size, PDO::PARAM_INT);
                $stmt->bindValue(':rel', $relPath);
                Db::bindBlob(
                    $stmt, ':dek',
                    $this->fileCipher->wrapDek($dek, $fileId)
                );
                $stmt->bindValue(
                    ':kv', $this->kms->currentVersion(), PDO::PARAM_INT
                );
                $stmt->bindValue(':exp', $state['expires_on'],
                    $state['expires_on'] === null
                        ? PDO::PARAM_NULL : PDO::PARAM_STR);
                $stmt->bindValue(':actor', $state['actor'], PDO::PARAM_INT);
                $stmt->bindValue(':now', date('Y-m-d H:i:s'));
                $stmt->execute();
                }
            } catch (\Throwable $e) {
                @unlink($writePath);
                if ($replaceRow === null) {
                    @unlink($absPath);
                }
                throw $e;
            }

            $this->audit->log(
                $state['actor'],
                $replaceRow !== null ? 'file.replace' : 'file.upload',
                'file', $fileId, $ip, 'ok'
            );
            return [
                'id' => $fileId,
                'doc_type' => $state['doc_type'],
                'mime' => $mime,
                'size_bytes' => $size,
                'title' => $state['title'],
                'expires_on' => $state['expires_on'],
                'file_available' => true,
                'file_missing' => false,
                'replaced' => $replaceRow !== null,
            ];
        } catch (UploadRejected $e) {
            $this->audit->log(
                $state['actor'], 'file.upload', 'file', null, $ip, 'denied'
            );
            throw new DomainException($e->errorCode);
        } finally {
            @unlink($tmpPath);
            if ($cleanPath !== null) {
                @unlink($cleanPath);
            }
        }
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listFiles(
        string $role,
        string $ownerType,
        ?string $ownerPublicId
    ): array {
        if (!self::canView($role, $ownerType)) {
            throw new ForbiddenException('E_FORBIDDEN');
        }
        $ownerId = $this->resolveOwnerId($ownerType, $ownerPublicId);
        if ($ownerId === null) {
            throw new DomainException('E_NOT_FOUND');
        }
        $stmt = $this->db->prepare(
            'SELECT * FROM files
             WHERE owner_type = :ot AND owner_id = :oid
               AND deleted_at IS NULL
             ORDER BY created_at DESC, id DESC'
        );
        $stmt->execute([':ot' => $ownerType, ':oid' => $ownerId]);
        return array_map(
            fn (array $row): array => $this->metadata($row),
            $stmt->fetchAll()
        );
    }

    /**
     * Authorise a download and return metadata + a decrypted temp path
     * the gateway streams in 0x15 chunks, then deletes.
     * @return array{metadata: array<string, mixed>, temp_path: string}
     */
    public function prepareDownload(
        int $actorId,
        string $role,
        string $fileIdHex,
        string $ip
    ): array {
        $row = $this->findFile($fileIdHex);
        if ($row === null || $row['deleted_at'] !== null) {
            throw new DomainException('E_NOT_FOUND');
        }
        if (!self::canView($role, (string) $row['owner_type'])) {
            $this->audit->log($actorId, 'file.download', 'file', $fileIdHex, $ip, 'denied');
            throw new ForbiddenException('E_FORBIDDEN');
        }
        if (!$this->blobAvailable($row)) {
            $this->audit->log(
                $actorId, 'file.download', 'file', $fileIdHex, $ip,
                'denied'
            );
            throw new DomainException('E_FILE_MISSING');
        }
        $absPath = $this->storageDir . '/' . $row['rel_path'];
        $realStorage = realpath($this->storageDir);
        $realFile = realpath($absPath);
        if ($realStorage === false || $realFile === false
            || !str_starts_with($realFile, $realStorage)) {
            throw new DomainException('E_FILE_MISSING');
        }
        $dek = $this->fileCipher->unwrapDek(
            (string) $row['wrapped_dek'],
            $fileIdHex,
            (int) $row['key_version']
        );
        $tempPath = $this->tmpDir . '/dl-' . PublicId::generateHex() . '.part';
        $in = fopen($realFile, 'rb');
        $out = fopen($tempPath, 'xb');
        if ($in === false || $out === false) {
            throw new DomainException('E_SERVER');
        }
        try {
            $this->fileCipher->decryptStream($in, $out, $dek);
        } catch (\Throwable $e) {
            fclose($in);
            fclose($out);
            @unlink($tempPath);
            throw $e;
        }
        fclose($in);
        fclose($out);
        chmod($tempPath, 0600);
        $this->audit->log($actorId, 'file.download', 'file', $fileIdHex, $ip, 'ok');
        return ['metadata' => $this->metadata($row), 'temp_path' => $tempPath];
    }

    public function deleteFile(
        int $actorId,
        string $role,
        string $fileIdHex,
        string $ip
    ): bool {
        $row = $this->findFile($fileIdHex);
        if ($row === null || $row['deleted_at'] !== null) {
            return false;
        }
        if (!self::canChange($role, (string) $row['owner_type'])) {
            $this->audit->log($actorId, 'file.delete', 'file', $fileIdHex, $ip, 'denied');
            throw new ForbiddenException('E_FORBIDDEN');
        }
        $stmt = $this->db->prepare(
            'UPDATE files SET deleted_at = :now WHERE id = :id'
        );
        $stmt->bindValue(':now', date('Y-m-d H:i:s'));
        $stmt->bindValue(':id', (int) $row['id'], PDO::PARAM_INT);
        $stmt->execute();
        @unlink($this->storageDir . '/' . $row['rel_path']);
        $this->audit->log($actorId, 'file.delete', 'file', $fileIdHex, $ip, 'ok');
        return true;
    }

    /** Attach a staged proof file to a payment (Step 6). */
    public function attachStagedToPayment(
        string $fileIdHex,
        int $paymentInternalId,
        int $actorId
    ): ?int {
        $row = $this->findFile($fileIdHex);
        if ($row === null || $row['owner_type'] !== 'staged'
            || (int) $row['owner_id'] !== $actorId
            || $row['deleted_at'] !== null) {
            return null;
        }
        $stmt = $this->db->prepare(
            'UPDATE files SET owner_type = :ot, owner_id = :oid
             WHERE id = :id'
        );
        $stmt->bindValue(':ot', 'payment');
        $stmt->bindValue(':oid', $paymentInternalId, PDO::PARAM_INT);
        $stmt->bindValue(':id', (int) $row['id'], PDO::PARAM_INT);
        $stmt->execute();
        return (int) $row['id'];
    }


    /** Persist upload state (shared mode); session key stored hashed. */
    private function saveUploadState(string $uploadIdHex): void
    {
        if (!$this->persistentUploads
            || !isset($this->uploads[$uploadIdHex])) {
            return;
        }
        $state = $this->uploads[$uploadIdHex];
        $state['session_hash'] = !empty($state['session_is_hash'])
            ? (string) $state['session']
            : hash('sha256', (string) $state['session']);
        unset($state['session'], $state['session_is_hash']);
        $path = $this->tmpDir . '/up-' . $uploadIdHex . '.json';
        file_put_contents($path, (string) json_encode($state), LOCK_EX);
        @chmod($path, 0600);
    }

    /** @return array<string, mixed>|null */
    private function loadUploadState(string $uploadIdHex): ?array
    {
        if (isset($this->uploads[$uploadIdHex])) {
            return $this->uploads[$uploadIdHex];
        }
        if (!$this->persistentUploads
            || !PublicId::isValidHex($uploadIdHex)) {
            return null;
        }
        $path = $this->tmpDir . '/up-' . $uploadIdHex . '.json';
        $state = is_file($path)
            ? json_decode((string) file_get_contents($path), true) : null;
        if (!is_array($state)
            || (int) ($state['started'] ?? 0) < time() - 7200) {
            @unlink($path);
            return null;
        }
        // Session identity is checked by hash in the callers via a
        // sentinel: store the hash where 'session' is expected and
        // compare hashed there. Simpler: keep both, callers compare
        // through sessionMatches().
        $state['session'] = $state['session_hash'] ?? '';
        $state['session_is_hash'] = true;
        $this->uploads[$uploadIdHex] = $state;
        return $state;
    }

    private function sessionMatches(array $state, string $sessionKey): bool
    {
        if (!empty($state['session_is_hash'])) {
            return hash_equals(
                (string) $state['session'], hash('sha256', $sessionKey)
            );
        }
        return ($state['session'] ?? null) === $sessionKey;
    }

    private function relativePath(
        string $ownerType,
        ?string $ownerPublicHex,
        string $docType,
        string $fileId
    ): string {
        if ($ownerType === 'labour' && $ownerPublicHex !== null) {
            $folder = $docType === 'payment_proof' ? 'proofs' : 'docs';
            return 'labour/' . substr($ownerPublicHex, 0, 2) . '/'
                . $ownerPublicHex . '/' . $folder . '/' . $fileId . '.bin';
        }
        if ($ownerType === 'company') {
            return 'company/' . $fileId . '.bin';
        }
        return 'staged/' . $fileId . '.bin';
    }

    private function resolveOwnerId(
        string $ownerType,
        ?string $ownerPublicId
    ): ?int {
        if ($ownerType === 'labour') {
            return $ownerPublicId !== null
                ? $this->labour->internalId($ownerPublicId) : null;
        }
        if ($ownerType === 'company') {
            // Public_id hex lists only that company's documents;
            // legacy null/'1' maps to the first company.
            $company = CompanyService::resolve(
                $this->db, $ownerPublicId, true
            );
            return $company['id'] ?? null;
        }
        return null;
    }

    /** @return array<string, mixed>|null */
    private function findFile(string $fileIdHex): ?array
    {
        if (!PublicId::isValidHex($fileIdHex)) {
            return null;
        }
        $stmt = $this->db->prepare(
            'SELECT * FROM files WHERE public_id = :pid'
        );
        Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($fileIdHex));
        $stmt->execute();
        $row = $stmt->fetch();
        return is_array($row) ? $row : null;
    }

    /** @param array<string, mixed> $row */
    public function blobAvailable(array $row): bool
    {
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

    /** @param array<string, mixed> $row */
    private function ownerPublicId(array $row): ?string
    {
        $query = match ((string) $row['owner_type']) {
            'labour' =>
                'SELECT public_id FROM labour WHERE id = :id',
            'company' =>
                'SELECT public_id FROM company WHERE id = :id',
            default => null,
        };
        if ($query === null) {
            return null;
        }
        $stmt = $this->db->prepare($query);
        $stmt->bindValue(':id', (int) $row['owner_id'], PDO::PARAM_INT);
        $stmt->execute();
        $owner = $stmt->fetch();
        return is_array($owner) && isset($owner['public_id'])
            ? PublicId::binaryToHex((string) $owner['public_id']) : null;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function metadata(array $row): array
    {
        $fileId = PublicId::binaryToHex((string) $row['public_id']);
        return [
            'id' => $fileId,
            'doc_type' => (string) $row['doc_type'],
            'mime' => (string) $row['mime'],
            'size_bytes' => (int) $row['size_bytes'],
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

    private function checkHourlyCap(int $actorId, int $bytes): void
    {
        if ($this->persistentUploads) {
            $this->checkHourlyCapFile($actorId, $bytes);
            return;
        }
        $now = time();
        if ($now - $this->hourWindowStart >= 3600) {
            $this->hourWindowStart = $now;
            $this->hourlyBytes = [];
        }
        $used = ($this->hourlyBytes[$actorId] ?? 0) + $bytes;
        if ($used > self::HOURLY_CAP) {
            throw new UploadRejected('hourly upload cap');
        }
        $this->hourlyBytes[$actorId] = $used;
    }

    private function checkHourlyCapFile(int $actorId, int $bytes): void
    {
        $path = $this->tmpDir . '/hourly.json';
        $handle = @fopen($path, 'c+');
        if ($handle === false) {
            return;
        }
        flock($handle, LOCK_EX);
        $raw = stream_get_contents($handle);
        $state = is_string($raw) && $raw !== ''
            ? json_decode($raw, true) : null;
        $now = time();
        if (!is_array($state)
            || $now - (int) ($state['window'] ?? 0) >= 3600) {
            $state = ['window' => $now, 'users' => []];
        }
        $used = (int) ($state['users'][(string) $actorId] ?? 0) + $bytes;
        if ($used > self::HOURLY_CAP) {
            flock($handle, LOCK_UN);
            fclose($handle);
            throw new UploadRejected('hourly upload cap');
        }
        $state['users'][(string) $actorId] = $used;
        ftruncate($handle, 0);
        rewind($handle);
        fwrite($handle, (string) json_encode($state));
        flock($handle, LOCK_UN);
        fclose($handle);
        @chmod($path, 0600);
    }
}
