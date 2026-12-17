<?php
declare(strict_types=1);

namespace Mrs\Domain;

use Mrs\Crypto\FieldCipher;
use Mrs\Crypto\Password;
use Mrs\Crypto\PublicId;
use PDO;

/**
 * Login (username + password only, owner decision 2026-12-17),
 * sessions, WS tickets, re-auth elevation (SPEC 8.2, 9).
 * All failures are generic (E_AUTH); unknown users get a dummy Argon2id
 * verify so response time does not reveal whether a username exists.
 */
final class AuthService
{
    public const SESSION_IDLE_SECONDS = 1800;       // 30 min
    public const SESSION_ABSOLUTE_SECONDS = 28800;  // 8 h
    public const TICKET_SECONDS = 30;
    public const ELEVATION_SECONDS = 300;           // re-auth valid 5 min
    private const MAX_FAILURES = 5;

    public function __construct(
        private PDO $db,
        private Password $passwords,
        private FieldCipher $fields,
        private Audit $audit,
    ) {
    }

    private static function now(): string
    {
        return date('Y-m-d H:i:s');
    }

    private static function token(): string
    {
        return rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    }

    /**
     * @return array{session_token: string, csrf_token: string,
     *               user: array{id: int, public_id: string,
     *                           username: string, role: string}}|null
     *         null on any failure (generic)
     */
    public function login(
        string $username,
        string $password,
        string $ip,
        string $userAgent
    ): ?array {
        if ($this->throttled($ip, $username)) {
            $this->audit->log(null, 'auth.login', 'user', null, $ip, 'denied');
            return null;
        }
        $stmt = $this->db->prepare(
            'SELECT id, public_id, username, pw_hash, totp_secret_enc,
                    role, status, failed_attempts, locked_until,
                    totp_last_step, key_version
             FROM users WHERE username = :username'
        );
        $stmt->execute([':username' => $username]);
        $user = $stmt->fetch();

        if (!is_array($user)) {
            $this->passwords->verify($password, $this->passwords->dummyHash());
            $this->recordFailure($ip, $username, null);
            $this->audit->log(null, 'auth.login', 'user', null, $ip, 'denied');
            return null;
        }

        $userId = (int) $user['id'];
        $publicIdHex = PublicId::binaryToHex((string) $user['public_id']);
        $locked = $user['locked_until'] !== null
            && (string) $user['locked_until'] > self::now();

        $passwordOk = $this->passwords->verify(
            $password,
            (string) $user['pw_hash'],
            (int) $user['key_version']
        );

        if (!$passwordOk || $locked || $user['status'] !== 'active') {
            $this->recordFailure($ip, $username, $user);
            $this->audit->log($userId, 'auth.login', 'user', $publicIdHex, $ip, 'denied');
            return null;
        }

        // Success: clear failures; rehash if Argon2 parameters changed.
        $update = $this->db->prepare(
            'UPDATE users SET failed_attempts = 0, locked_until = NULL,
                    updated_at = :now
             WHERE id = :id'
        );
        $update->execute([':now' => self::now(), ':id' => $userId]);
        if ($this->passwords->needsRehash((string) $user['pw_hash'])) {
            $rehash = $this->db->prepare(
                'UPDATE users SET pw_hash = :hash WHERE id = :id'
            );
            $rehash->execute([
                ':hash' => $this->passwords->hash($password),
                ':id' => $userId,
            ]);
        }
        $this->clearThrottle($ip, $username);

        $sessionToken = self::token();
        $csrfToken = self::token();
        $insert = $this->db->prepare(
            'INSERT INTO sessions
             (token_hash, user_id, csrf_hash, created_at, last_seen,
              expires_at, elevated_until, ua_hash)
             VALUES (:th, :uid, :ch, :now_a, :now_b, :exp, NULL, :ua)'
        );
        Db::bindBlob($insert, ':th', hash('sha256', $sessionToken, true));
        $insert->bindValue(':uid', $userId, PDO::PARAM_INT);
        Db::bindBlob($insert, ':ch', hash('sha256', $csrfToken, true));
        $now = self::now();
        $insert->bindValue(':now_a', $now);
        $insert->bindValue(':now_b', $now);
        $insert->bindValue(
            ':exp',
            date('Y-m-d H:i:s', time() + self::SESSION_ABSOLUTE_SECONDS)
        );
        Db::bindBlob($insert, ':ua', hash('sha256', $userAgent, true));
        $insert->execute();

        $this->audit->log($userId, 'auth.login', 'user', $publicIdHex, $ip, 'ok');
        return [
            'session_token' => $sessionToken,
            'csrf_token' => $csrfToken,
            'user' => [
                'id' => $userId,
                'public_id' => $publicIdHex,
                'username' => (string) $user['username'],
                'role' => (string) $user['role'],
            ],
        ];
    }

    /**
     * Validate a session token. Returns session+user or null.
     * @return array{user_id: int, public_id: string, username: string,
     *               role: string, elevated: bool, session_hash: string}|null
     */
    public function validateSession(string $sessionToken, bool $touch = true): ?array
    {
        $hash = hash('sha256', $sessionToken, true);
        $stmt = $this->db->prepare(
            'SELECT s.token_hash, s.last_seen, s.expires_at, s.elevated_until,
                    u.id AS user_id, u.public_id, u.username, u.role, u.status
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = :th'
        );
        Db::bindBlob($stmt, ':th', $hash);
        $stmt->execute();
        $row = $stmt->fetch();
        if (!is_array($row) || $row['status'] !== 'active') {
            return null;
        }
        $now = time();
        if ((string) $row['expires_at'] <= date('Y-m-d H:i:s', $now)
            || strtotime((string) $row['last_seen']) < $now - self::SESSION_IDLE_SECONDS) {
            $this->revokeSession($sessionToken);
            return null;
        }
        if ($touch) {
            $update = $this->db->prepare(
                'UPDATE sessions SET last_seen = :now WHERE token_hash = :th'
            );
            $update->bindValue(':now', self::now());
            Db::bindBlob($update, ':th', $hash);
            $update->execute();
        }
        return [
            'user_id' => (int) $row['user_id'],
            'public_id' => PublicId::binaryToHex((string) $row['public_id']),
            'username' => (string) $row['username'],
            'role' => (string) $row['role'],
            'elevated' => $row['elevated_until'] !== null
                && (string) $row['elevated_until'] > self::now(),
            'session_hash' => $hash,
        ];
    }

    public function checkCsrf(string $sessionToken, string $csrfToken): bool
    {
        $stmt = $this->db->prepare(
            'SELECT csrf_hash FROM sessions WHERE token_hash = :th'
        );
        Db::bindBlob($stmt, ':th', hash('sha256', $sessionToken, true));
        $stmt->execute();
        $row = $stmt->fetch();
        return is_array($row)
            && hash_equals((string) $row['csrf_hash'], hash('sha256', $csrfToken, true));
    }

    public function logout(string $sessionToken, string $ip): void
    {
        $session = $this->validateSession($sessionToken, false);
        $this->revokeSession($sessionToken);
        if ($session !== null) {
            $this->audit->log(
                $session['user_id'], 'auth.logout', 'user',
                $session['public_id'], $ip, 'ok'
            );
        }
    }

    public function revokeSession(string $sessionToken): void
    {
        $stmt = $this->db->prepare(
            'DELETE FROM sessions WHERE token_hash = :th'
        );
        Db::bindBlob($stmt, ':th', hash('sha256', $sessionToken, true));
        $stmt->execute();
    }

    public function revokeUserSessions(int $userId): void
    {
        $stmt = $this->db->prepare('DELETE FROM sessions WHERE user_id = :uid');
        $stmt->execute([':uid' => $userId]);
    }

    /**
     * Issue a single-use 30s WS ticket bound to the session (SPEC 8.2).
     * Returns "<ticket_id_hex>.<secret>"; only SHA-256(secret) is stored
     * and the secret is never sent over the WebSocket (docs/PROTOCOL.md).
     */
    public function issueWsTicket(string $sessionToken): ?string
    {
        $session = $this->validateSession($sessionToken);
        if ($session === null) {
            return null;
        }
        $ticketId = random_bytes(16);
        $secret = self::token();
        $stmt = $this->db->prepare(
            'INSERT INTO ws_tickets
             (ticket_id, ticket_hash, session_hash, expires_at, used)
             VALUES (:tid, :th, :sh, :exp, 0)'
        );
        Db::bindBlob($stmt, ':tid', $ticketId);
        Db::bindBlob($stmt, ':th', hash('sha256', $secret, true));
        Db::bindBlob($stmt, ':sh', $session['session_hash']);
        $stmt->bindValue(
            ':exp',
            date('Y-m-d H:i:s', time() + self::TICKET_SECONDS)
        );
        $stmt->execute();
        return bin2hex($ticketId) . '.' . $secret;
    }

    /**
     * Consume a ticket by proof of possession (docs/PROTOCOL.md):
     * proof = HMAC-SHA256(key = stored ticket_hash, msg = transcript).
     * Returns the bound session user or null. Atomic single use.
     * @return array{user_id: int, public_id: string, username: string,
     *               role: string, elevated: bool, session_hash: string}|null
     */
    public function consumeWsTicketProof(
        string $ticketIdHex,
        string $proof,
        string $transcript
    ): ?array {
        if (!PublicId::isValidHex($ticketIdHex) || strlen($proof) !== 32) {
            return null;
        }
        $ticketId = PublicId::hexToBinary($ticketIdHex);
        $stmt = $this->db->prepare(
            'SELECT ticket_hash, session_hash, expires_at, used
             FROM ws_tickets WHERE ticket_id = :tid'
        );
        Db::bindBlob($stmt, ':tid', $ticketId);
        $stmt->execute();
        $row = $stmt->fetch();
        if (!is_array($row) || (int) $row['used'] !== 0
            || (string) $row['expires_at'] <= self::now()) {
            return null;
        }
        $expected = hash_hmac(
            'sha256', $transcript, (string) $row['ticket_hash'], true
        );
        if (!hash_equals($expected, $proof)) {
            return null;
        }
        $update = $this->db->prepare(
            'UPDATE ws_tickets SET used = 1
             WHERE ticket_id = :tid AND used = 0 AND expires_at > :now'
        );
        Db::bindBlob($update, ':tid', $ticketId);
        $update->bindValue(':now', self::now());
        $update->execute();
        if ($update->rowCount() !== 1) {
            return null;
        }
        return $this->sessionByHash((string) $row['session_hash']);
    }

    /**
     * @return array{user_id: int, public_id: string, username: string,
     *               role: string, elevated: bool, session_hash: string}|null
     */
    public function sessionByHash(string $sessionHash): ?array
    {
        $stmt = $this->db->prepare(
            'SELECT s.last_seen, s.expires_at, s.elevated_until,
                    u.id AS user_id, u.public_id, u.username, u.role, u.status
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = :th'
        );
        Db::bindBlob($stmt, ':th', $sessionHash);
        $stmt->execute();
        $s = $stmt->fetch();
        if (!is_array($s) || $s['status'] !== 'active'
            || (string) $s['expires_at'] <= self::now()
            || strtotime((string) $s['last_seen'])
                < time() - self::SESSION_IDLE_SECONDS) {
            return null;
        }
        return [
            'user_id' => (int) $s['user_id'],
            'public_id' => PublicId::binaryToHex((string) $s['public_id']),
            'username' => (string) $s['username'],
            'role' => (string) $s['role'],
            'elevated' => $s['elevated_until'] !== null
                && (string) $s['elevated_until'] > self::now(),
            'session_hash' => $sessionHash,
        ];
    }

    /** Re-authenticate (password only) to elevate the session. */
    public function reauth(
        string $sessionToken,
        string $password,
        string $ip
    ): bool {
        $session = $this->validateSession($sessionToken);
        if ($session === null) {
            return false;
        }
        return $this->elevateIfPasswordOk(
            $session, $password, $ip, hash('sha256', $sessionToken, true)
        );
    }

    /**
     * Re-auth from an already-validated WS session (gateway path).
     * @param array{user_id: int, public_id: string, session_hash: string} $session
     */
    public function reauthSession(
        array $session,
        string $password,
        string $ip
    ): bool {
        return $this->elevateIfPasswordOk(
            $session, $password, $ip, $session['session_hash']
        );
    }

    /** @param array{user_id: int, public_id: string} $session */
    private function elevateIfPasswordOk(
        array $session,
        string $password,
        string $ip,
        string $sessionHash
    ): bool {
        $stmt = $this->db->prepare(
            'SELECT pw_hash, key_version FROM users WHERE id = :id'
        );
        $stmt->execute([':id' => $session['user_id']]);
        $user = $stmt->fetch();
        if (!is_array($user)
            || !$this->passwords->verify(
                $password,
                (string) $user['pw_hash'],
                (int) $user['key_version']
            )) {
            $this->audit->log($session['user_id'], 'auth.reauth', 'user',
                $session['public_id'], $ip, 'denied');
            return false;
        }
        $updateSession = $this->db->prepare(
            'UPDATE sessions SET elevated_until = :until WHERE token_hash = :th'
        );
        $updateSession->bindValue(
            ':until',
            date('Y-m-d H:i:s', time() + self::ELEVATION_SECONDS)
        );
        Db::bindBlob($updateSession, ':th', $sessionHash);
        $updateSession->execute();
        $this->audit->log($session['user_id'], 'auth.reauth', 'user',
            $session['public_id'], $ip, 'ok');
        return true;
    }

    private function throttleKey(string $ip, string $username): string
    {
        return hash('sha256', $ip . '|' . strtolower($username), true);
    }

    private function throttled(string $ip, string $username): bool
    {
        $stmt = $this->db->prepare(
            'SELECT locked_until FROM auth_throttle WHERE throttle_key = :key'
        );
        Db::bindBlob($stmt, ':key', $this->throttleKey($ip, $username));
        $stmt->execute();
        $row = $stmt->fetch();
        return is_array($row) && $row['locked_until'] !== null
            && (string) $row['locked_until'] > self::now();
    }

    /** @param array<string, mixed>|null $user */
    private function recordFailure(string $ip, string $username, ?array $user): void
    {
        // IP+username throttle: 5 failures in a window locks 15 min,
        // doubling on each further lock (SPEC 9 exponential).
        $key = $this->throttleKey($ip, $username);
        $stmt = $this->db->prepare(
            'SELECT failures, window_start FROM auth_throttle
             WHERE throttle_key = :key'
        );
        Db::bindBlob($stmt, ':key', $key);
        $stmt->execute();
        $row = $stmt->fetch();
        $failures = 1;
        if (is_array($row)
            && strtotime((string) $row['window_start']) > time() - 900) {
            $failures = (int) $row['failures'] + 1;
        }
        $lockedUntil = null;
        if ($failures >= self::MAX_FAILURES) {
            $exponent = min($failures - self::MAX_FAILURES, 6);
            $lockedUntil = date(
                'Y-m-d H:i:s',
                time() + 900 * (2 ** $exponent)
            );
        }
        if (is_array($row)) {
            $update = $this->db->prepare(
                'UPDATE auth_throttle
                 SET failures = :f, window_start = :ws, locked_until = :lu
                 WHERE throttle_key = :key'
            );
            $update->bindValue(':f', $failures, PDO::PARAM_INT);
            $update->bindValue(':ws', self::now());
            $update->bindValue(':lu', $lockedUntil,
                $lockedUntil === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
            Db::bindBlob($update, ':key', $key);
            $update->execute();
        } else {
            $insert = $this->db->prepare(
                'INSERT INTO auth_throttle
                 (throttle_key, failures, window_start, locked_until)
                 VALUES (:key, :f, :ws, :lu)'
            );
            Db::bindBlob($insert, ':key', $key);
            $insert->bindValue(':f', $failures, PDO::PARAM_INT);
            $insert->bindValue(':ws', self::now());
            $insert->bindValue(':lu', $lockedUntil,
                $lockedUntil === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
            $insert->execute();
        }

        if ($user !== null) {
            $attempts = (int) $user['failed_attempts'] + 1;
            $userLock = null;
            if ($attempts >= self::MAX_FAILURES) {
                $exponent = min($attempts - self::MAX_FAILURES, 6);
                $userLock = date('Y-m-d H:i:s', time() + 900 * (2 ** $exponent));
            }
            $update = $this->db->prepare(
                'UPDATE users SET failed_attempts = :f, locked_until = :lu
                 WHERE id = :id'
            );
            $update->bindValue(':f', $attempts, PDO::PARAM_INT);
            $update->bindValue(':lu', $userLock,
                $userLock === null ? PDO::PARAM_NULL : PDO::PARAM_STR);
            $update->bindValue(':id', (int) $user['id'], PDO::PARAM_INT);
            $update->execute();
        }
    }

    private function clearThrottle(string $ip, string $username): void
    {
        $stmt = $this->db->prepare(
            'DELETE FROM auth_throttle WHERE throttle_key = :key'
        );
        Db::bindBlob($stmt, ':key', $this->throttleKey($ip, $username));
        $stmt->execute();
    }
}
