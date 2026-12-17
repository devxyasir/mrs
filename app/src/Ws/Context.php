<?php
declare(strict_types=1);

namespace Mrs\Ws;

use Mrs\Domain\Audit;
use Mrs\Domain\AuthService;
use PDO;

/** Per-connection handler context. */
final class Context
{
    /**
     * @param array{user_id: int, public_id: string, username: string,
     *              role: string, elevated: bool, session_hash: string} $session
     */
    public function __construct(
        public array $session,
        public string $ip,
        public PDO $db,
        public Audit $audit,
        public AuthService $auth,
        public mixed $services = null,
    ) {
    }

    public function userId(): int
    {
        return $this->session['user_id'];
    }

    public function role(): string
    {
        return $this->session['role'];
    }

    /** Refresh elevation/session state from the DB (after reauth etc.). */
    public function refreshSession(): bool
    {
        $fresh = $this->auth->sessionByHash($this->session['session_hash']);
        if ($fresh === null) {
            return false;
        }
        $this->session = $fresh;
        return true;
    }
}
