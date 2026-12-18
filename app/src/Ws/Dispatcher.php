<?php
declare(strict_types=1);

namespace Mrs\Ws;

use Mrs\Security\ForbiddenException;
use Mrs\Security\Rbac;
use Mrs\Domain\DomainException;
use Mrs\Validation\ValidationException;

/**
 * Request routing inside the encrypted channel (SPEC 8.5, 8.7, 9, 10).
 * Every handler follows: authorise, validate, act, audit. The dispatcher
 * enforces authorisation + re-auth + gateway limits before the handler,
 * and returns only generic error codes.
 */
final class Dispatcher
{
    /** @var array<string, callable(Context, array): array> */
    private array $handlers = [];

    /** @param callable(Context, array): array $handler */
    public function register(string $action, callable $handler): void
    {
        if (!in_array($action, Rbac::actions(), true)) {
            throw new \InvalidArgumentException('unknown action');
        }
        $this->handlers[$action] = $handler;
    }

    /** @return list<string> */
    public function registeredActions(): array
    {
        return array_keys($this->handlers);
    }

    /**
     * Handle one decrypted request plaintext; returns response plaintext.
     * $rateLimiter is per connection.
     */
    public function dispatch(
        Context $ctx,
        string $plaintext,
        RateLimiter $rateLimiter
    ): string {
        return $this->dispatchWithStream($ctx, $plaintext, $rateLimiter)[0];
    }

    /**
     * @return array{0: string, 1: ?StreamResult}
     */
    public function dispatchWithStream(
        Context $ctx,
        string $plaintext,
        RateLimiter $rateLimiter
    ): array {
        $request = json_decode($plaintext, true);
        $id = is_array($request) && isset($request['id'])
            && is_string($request['id']) ? $request['id'] : '';
        $respond = static fn (bool $ok, mixed $payload): string =>
            (string) json_encode($ok
                ? ['id' => $id, 'ok' => true, 'data' => $payload]
                : ['id' => $id, 'ok' => false, 'code' => $payload]);

        if (!is_array($request) || $id === '' || strlen($id) > 64
            || !isset($request['action']) || !is_string($request['action'])
            || !isset($request['params']) || !is_array($request['params'])) {
            return [$respond(false, 'E_VALIDATION'), null];
        }
        if (!$rateLimiter->allow()) {
            return [$respond(false, 'E_RATE'), null];
        }
        // Database import carries a whole SQL file (max 25 MiB,
        // enforced again in the handler/service); every other
        // action keeps the 10,000-char string cap.
        $maxString = ($request['action'] ?? null)
            === 'settings.import.sql' ? 26214400 : 10000;
        if (!self::withinLimits($request['params'], 1, $maxString)) {
            return [$respond(false, 'E_VALIDATION'), null];
        }

        $action = $request['action'];
        if (!isset($this->handlers[$action])) {
            return [$respond(false, 'E_NOT_FOUND'), null];
        }
        try {
            Rbac::assert($ctx->role(), $action);
        } catch (ForbiddenException) {
            $ctx->audit->log($ctx->userId(), $action, null, null, $ctx->ip, 'denied');
            return [$respond(false, 'E_FORBIDDEN'), null];
        }
        if (Rbac::requiresReauth($action)) {
            if (!$ctx->refreshSession() || !$ctx->session['elevated']) {
                return [$respond(false, 'E_AUTH'), null];
            }
        }

        try {
            $data = ($this->handlers[$action])($ctx, $request['params']);
            if ($data instanceof StreamResult) {
                return [$respond(true, $data->metadata), $data];
            }
            return [$respond(true, $data), null];
        } catch (DomainException $e) {
            return [$respond(false, $e->errorCode), null];
        } catch (ValidationException) {
            return [$respond(false, 'E_VALIDATION'), null];
        } catch (ForbiddenException) {
            $ctx->audit->log($ctx->userId(), $action, null, null, $ctx->ip, 'denied');
            return [$respond(false, 'E_FORBIDDEN'), null];
        } catch (\Throwable) {
            // Never leak stack traces, SQL errors, or paths (SPEC 8.5).
            return [$respond(false, 'E_SERVER'), null];
        }
    }

    /** Params depth <= 5, strings <= 10,000 chars (SPEC 8.7). */
    private static function withinLimits(
        mixed $value,
        int $depth,
        int $maxString = 10000
    ): bool {
        if ($depth > 5) {
            return false;
        }
        if (is_string($value)) {
            return strlen($value) <= $maxString;
        }
        if (is_array($value)) {
            foreach ($value as $item) {
                if (!self::withinLimits(
                    $item, $depth + 1, $maxString)) {
                    return false;
                }
            }
            return true;
        }
        return is_int($value) || is_bool($value) || $value === null
            || is_float($value);
    }
}
