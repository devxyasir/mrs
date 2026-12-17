<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\Kms;
use Mrs\Crypto\Password;
use Mrs\Crypto\PublicId;
use Mrs\Security\Rbac;
use PDO;

/**
 * Staff accounts (owner decision 2026-12-17): username + password
 * only. The admin creates the account directly with a password and
 * resets passwords directly. No TOTP, no recovery codes, no
 * enrolment tokens. Legacy totp/recovery columns hold inert
 * placeholders for schema compatibility with existing installs.
 */
final class UserService
{
    public function __construct(
        private PDO $db,
        private Kms $kms,
        private Password $passwords,
        private FieldCipher $fields,
        private Audit $audit,
    ) {
    }

    /** @return array{public_id: string} */
    public function createUser(
        int $actorId,
        string $username,
        string $password,
        string $role,
        string $ip
    ): array {
        if (!in_array($role, Rbac::ROLES, true)) {
            throw new \InvalidArgumentException('invalid role');
        }
        // Password policy throws before anything is written.
        $pwHash = $this->passwords->hash($password);
        $publicIdHex = PublicId::generateHex();
        $now = date('Y-m-d H:i:s');
        $totpEnc = $this->fields->encrypt(
            random_bytes(20),
            FieldCipher::aad('users', 'totp_secret_enc', $publicIdHex)
        );
        $recoveryEnc = $this->fields->encrypt(
            '[]',
            FieldCipher::aad('users', 'recovery_hashes_enc', $publicIdHex)
        );
        $stmt = $this->db->prepare(
            'INSERT INTO users
             (public_id, username, pw_hash, totp_secret_enc,
              recovery_hashes_enc, role, status, key_version,
              created_at, updated_at)
             VALUES (:pid, :username, :pw, :totp, :recovery, :role,
                     :status, :kv, :now_a, :now_b)'
        );
        Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($publicIdHex));
        $stmt->bindValue(':username', $username);
        $stmt->bindValue(':pw', $pwHash);
        Db::bindBlob($stmt, ':totp', $totpEnc);
        Db::bindBlob($stmt, ':recovery', $recoveryEnc);
        $stmt->bindValue(':role', $role);
        $stmt->bindValue(':status', 'active');
        $stmt->bindValue(':kv', $this->kms->currentVersion(), PDO::PARAM_INT);
        $stmt->bindValue(':now_a', $now);
        $stmt->bindValue(':now_b', $now);
        $stmt->execute();
        $this->audit->log($actorId, 'user.create', 'user', $publicIdHex, $ip, 'ok');
        return ['public_id' => $publicIdHex];
    }

    /** Disable a user and revoke all their sessions (SPEC 9). */
    public function disableUser(
        int $actorId,
        string $targetPublicIdHex,
        string $ip,
        AuthService $auth
    ): bool {
        $stmt = $this->db->prepare(
            'SELECT id FROM users WHERE public_id = :pid'
        );
        Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($targetPublicIdHex));
        $stmt->execute();
        $row = $stmt->fetch();
        if (!is_array($row)) {
            return false;
        }
        $update = $this->db->prepare(
            'UPDATE users SET status = :status, updated_at = :now
             WHERE id = :id'
        );
        $update->bindValue(':status', 'disabled');
        $update->bindValue(':now', date('Y-m-d H:i:s'));
        $update->bindValue(':id', (int) $row['id'], PDO::PARAM_INT);
        $update->execute();
        $auth->revokeUserSessions((int) $row['id']);
        $this->audit->log(
            $actorId, 'user.disable', 'user', $targetPublicIdHex, $ip, 'ok'
        );
        return true;
    }

    /** @return list<array<string, mixed>> */
    public function listUsers(): array
    {
        $stmt = $this->db->prepare(
            'SELECT public_id, username, role, status, created_at
             FROM users ORDER BY created_at ASC, id ASC'
        );
        $stmt->execute();
        return array_map(static fn (array $row): array => [
            'id' => PublicId::binaryToHex((string) $row['public_id']),
            'username' => (string) $row['username'],
            'role' => (string) $row['role'],
            'status' => (string) $row['status'],
            'created_at' => (string) $row['created_at'],
        ], $stmt->fetchAll());
    }

    /**
     * Admin reset: set a new password directly, account active,
     * sessions revoked, lockout cleared. Also revives legacy
     * pending accounts from the old enrolment flow.
     */
    public function resetUser(
        int $actorId,
        string $targetPublicIdHex,
        string $password,
        string $ip,
        AuthService $auth
    ): bool {
        if (!PublicId::isValidHex($targetPublicIdHex)) {
            return false;
        }
        $stmt = $this->db->prepare(
            'SELECT id FROM users WHERE public_id = :pid'
        );
        Db::bindBlob($stmt, ':pid', PublicId::hexToBinary($targetPublicIdHex));
        $stmt->execute();
        $row = $stmt->fetch();
        if (!is_array($row)) {
            return false;
        }
        $userId = (int) $row['id'];
        $update = $this->db->prepare(
            'UPDATE users
             SET pw_hash = :pw, status = :status,
                 failed_attempts = 0, locked_until = NULL,
                 key_version = :kv, updated_at = :now
             WHERE id = :id'
        );
        $update->bindValue(':pw', $this->passwords->hash($password));
        $update->bindValue(':status', 'active');
        $update->bindValue(':kv', $this->kms->currentVersion(), PDO::PARAM_INT);
        $update->bindValue(':now', date('Y-m-d H:i:s'));
        $update->bindValue(':id', $userId, PDO::PARAM_INT);
        $update->execute();
        $auth->revokeUserSessions($userId);
        $this->audit->log(
            $actorId, 'user.reset', 'user', $targetPublicIdHex, $ip, 'ok'
        );
        return true;
    }
}
