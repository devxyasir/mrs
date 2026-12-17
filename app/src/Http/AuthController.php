<?php
declare(strict_types=1);

namespace Mrs\Http;

use Mrs\Domain\AuthService;
use Mrs\Validation\Schema;
use Mrs\Validation\ValidationException;

/**
 * The complete HTTP surface (SPEC 2, 8.2): login, logout, ws-ticket.
 * Returns [status, body array, set-cookie value or null].
 */
final class AuthController
{
    public const COOKIE_NAME = '__Host-mrs_sid';
    public const COOKIE_NAME_SUBFOLDER = 'mrs_sid';

    /**
     * $basePath '' at domain root, '/mrs' in a subfolder. __Host-
     * cookies require Path=/ and Secure, so subfolder (or plain
     * HTTP before SSL is on) installs use a plain name scoped to
     * the base path. $transport tells the frontend 'ws' or 'http'.
     */
    public function __construct(
        private AuthService $auth,
        private string $basePath = '',
        private bool $secure = true,
        private string $transport = 'ws',
    ) {
    }

    public function cookieName(): string
    {
        return $this->basePath === '' && $this->secure
            ? self::COOKIE_NAME : self::COOKIE_NAME_SUBFOLDER;
    }

    /** @return list<string> names a session cookie may arrive under */
    public static function cookieNames(): array
    {
        return [self::COOKIE_NAME, self::COOKIE_NAME_SUBFOLDER];
    }

    public function sessionCookie(string $token): string
    {
        return $this->cookieName() . '=' . $token
            . '; Path=' . ($this->basePath === '' ? '/' : $this->basePath . '/')
            . '; HttpOnly; SameSite=Strict'
            . ($this->secure ? '; Secure' : '');
    }

    public function clearCookie(): string
    {
        return $this->cookieName()
            . '=; Path=' . ($this->basePath === '' ? '/' : $this->basePath . '/')
            . '; HttpOnly; SameSite=Strict; Max-Age=0'
            . ($this->secure ? '; Secure' : '');
    }

    /**
     * @param array<string, mixed> $body decoded JSON body
     * @return array{0: int, 1: array<string, mixed>, 2: ?string}
     */
    public function login(array $body, string $ip, string $userAgent): array
    {
        try {
            $in = Schema::make([
                'username' => ['type' => 'username'],
                'password' => ['type' => 'password'],
            ])->validate($body);
        } catch (ValidationException) {
            return [401, ['ok' => false, 'code' => 'E_AUTH'], null];
        }
        $result = $this->auth->login(
            $in['username'], $in['password'], $ip, $userAgent
        );
        if ($result === null) {
            return [401, ['ok' => false, 'code' => 'E_AUTH'], null];
        }
        return [200, [
            'ok' => true,
            'transport' => $this->transport,
            'base_path' => $this->basePath,
            'csrf_token' => $result['csrf_token'],
            'user' => [
                'id' => $result['user']['public_id'],
                'username' => $result['user']['username'],
                'role' => $result['user']['role'],
            ],
        ], $this->sessionCookie($result['session_token'])];
    }

    /**
     * @return array{0: int, 1: array<string, mixed>, 2: ?string}
     */
    public function logout(?string $sessionToken, ?string $csrf, string $ip): array
    {
        if ($sessionToken !== null && $csrf !== null
            && $this->auth->checkCsrf($sessionToken, $csrf)) {
            $this->auth->logout($sessionToken, $ip);
        }
        return [200, ['ok' => true], $this->clearCookie()];
    }

    /**
     * @return array{0: int, 1: array<string, mixed>, 2: ?string}
     */
    public function wsTicket(?string $sessionToken, ?string $csrf): array
    {
        if ($sessionToken === null || $csrf === null
            || !$this->auth->checkCsrf($sessionToken, $csrf)) {
            return [401, ['ok' => false, 'code' => 'E_AUTH'], null];
        }
        $ticket = $this->auth->issueWsTicket($sessionToken);
        if ($ticket === null) {
            return [401, ['ok' => false, 'code' => 'E_AUTH'], null];
        }
        return [200, ['ok' => true, 'ticket' => $ticket], null];
    }
}
