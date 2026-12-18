<?php
declare(strict_types=1);

namespace Mrs\Http;

use Mrs\Crypto\PublicId;
use Mrs\Domain\Audit;
use Mrs\Domain\AuthService;
use Mrs\Domain\DomainException;
use Mrs\Domain\Services;
use Mrs\Security\ForbiddenException;
use Mrs\Security\Rbac;
use Mrs\Ws\Context;
use Mrs\Ws\Dispatcher;
use Mrs\Ws\RateLimiter;

/**
 * HTTP API transport for shared hosting (no Workerman there).
 * POST <base>/api, session cookie + X-CSRF-Token, JSON
 * {action, params} -> {ok, data} / {ok:false, code}, same codes as
 * the WS dispatcher, which does all RBAC/validation/audit. File
 * chunks travel base64 in JSON at the same 64 KiB cap as WS frames.
 * Only enabled when config mode is 'shared' (public/index.php).
 */
final class HttpApi
{
    public const CHUNK_BYTES = 65536;

    public function __construct(
        private AuthService $auth,
        private Dispatcher $dispatcher,
        private Services $services,
        private Audit $audit,
        private string $tmpDir,
        private \PDO $db,
    ) {
    }

    /**
     * @param array<string, mixed> $body decoded JSON body
     * @return array{0: int, 1: array<string, mixed>}
     */
    public function handle(
        ?string $sessionToken,
        ?string $csrf,
        string $ip,
        array $body
    ): array {
        if ($sessionToken === null || $csrf === null
            || !$this->auth->checkCsrf($sessionToken, $csrf)) {
            return [401, ['ok' => false, 'code' => 'E_AUTH']];
        }
        $session = $this->auth->validateSession($sessionToken);
        if ($session === null) {
            return [401, ['ok' => false, 'code' => 'E_AUTH']];
        }
        $action = $body['action'] ?? null;
        $params = $body['params'] ?? null;
        if (!is_string($action) || !is_array($params)) {
            return [422, ['ok' => false, 'code' => 'E_VALIDATION']];
        }
        // File chunks are exempt from the general bucket: a 25 MB
        // document is 400 chunk requests, far beyond a 40 burst,
        // and chunk routes already require session + CSRF + RBAC
        // with per-upload size and hourly caps in FileService.
        $isChunk = $action === 'file.upload.chunk'
            || $action === 'file.download.chunk';
        if (!$isChunk
            && !$this->rateAllow(bin2hex($session['session_hash']))) {
            return [429, ['ok' => false, 'code' => 'E_RATE']];
        }
        $ctx = new Context(
            $session, $ip, $this->db, $this->audit,
            $this->auth, $this->services
        );
        try {
            if ($action === 'file.upload.chunk') {
                return [200, ['ok' => true, 'data' =>
                    $this->uploadChunk($ctx, $params)]];
            }
            if ($action === 'file.download.chunk') {
                return [200, ['ok' => true, 'data' =>
                    $this->downloadChunk($ctx, $params)]];
            }
        } catch (ForbiddenException) {
            $this->audit->log(
                $ctx->userId(), $action, null, null, $ip, 'denied'
            );
            return [403, ['ok' => false, 'code' => 'E_FORBIDDEN']];
        } catch (DomainException $e) {
            return [self::statusFor($e->errorCode),
                ['ok' => false, 'code' => $e->errorCode]];
        } catch (\Throwable) {
            return [500, ['ok' => false, 'code' => 'E_SERVER']];
        }

        $plaintext = (string) json_encode([
            'id' => 'http', 'action' => $action, 'params' => $params,
        ]);
        [$response, $stream] = $this->dispatcher->dispatchWithStream(
            $ctx, $plaintext, new RateLimiter()
        );
        $decoded = json_decode($response, true);
        if (!is_array($decoded) || ($decoded['ok'] ?? false) !== true) {
            $code = is_array($decoded) && is_string($decoded['code'] ?? null)
                ? $decoded['code'] : 'E_SERVER';
            return [self::statusFor($code), ['ok' => false, 'code' => $code]];
        }
        $data = is_array($decoded['data'] ?? null) ? $decoded['data'] : [];
        if ($stream !== null) {
            $data = $this->stashDownload($ctx, $stream->tempPath, $data);
        }
        return [200, ['ok' => true, 'data' => $data]];
    }

    private static function statusFor(string $code): int
    {
        return match ($code) {
            'E_AUTH' => 401,
            'E_FORBIDDEN', 'E_ADMIN_PASSWORD',
            'E_EXPORT_PASSWORD' => 403,
            'E_EXPORT_NOT_SET' => 409,
            'E_NOT_FOUND', 'E_FILE_MISSING' => 404,
            'E_VALIDATION' => 422,
            'E_RATE' => 429,
            default => str_starts_with($code, 'E_UPLOAD_')
                ? 422 : 500,
        };
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    private function uploadChunk(Context $ctx, array $params): array
    {
        Rbac::assert($ctx->role(), 'file.upload.chunk');
        $uploadId = $params['upload_id'] ?? null;
        $index = $params['index'] ?? null;
        $b64 = $params['data_b64'] ?? null;
        if (!is_string($uploadId) || !PublicId::isValidHex($uploadId)
            || !is_int($index) || $index < 0 || !is_string($b64)
            || strlen($b64) > 90000) {
            throw new DomainException('E_UPLOAD_INCOMPLETE');
        }
        $data = base64_decode($b64, true);
        if ($data === false || strlen($data) > self::CHUNK_BYTES) {
            throw new DomainException('E_UPLOAD_INCOMPLETE');
        }
        $this->services->files->uploadChunk(
            $uploadId,
            $index,
            $data,
            bin2hex($ctx->session['session_hash'])
        );
        return ['index' => $index, 'received' => strlen($data)];
    }

    /**
     * Move the decrypted temp file to a session-bound download stash;
     * chunks are then fetched one by one and the stash is deleted on
     * the last chunk (or after 10 minutes by the sweep below).
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    private function stashDownload(
        Context $ctx,
        string $tempPath,
        array $data
    ): array {
        $this->sweepDownloads();
        $token = bin2hex(random_bytes(32));
        $stash = $this->tmpDir . '/dl-' . $token . '.bin';
        if (!@rename($tempPath, $stash)) {
            @unlink($tempPath);
            throw new DomainException('E_SERVER');
        }
        chmod($stash, 0600);
        $size = (int) filesize($stash);
        $meta = [
            'session' => hash(
                'sha256', bin2hex($ctx->session['session_hash'])
            ),
            'size' => $size,
            'expires' => time() + 600,
        ];
        file_put_contents(
            $this->tmpDir . '/dl-' . $token . '.json',
            (string) json_encode($meta),
            LOCK_EX
        );
        chmod($this->tmpDir . '/dl-' . $token . '.json', 0600);
        $data['download_id'] = $token;
        $data['chunks'] = (int) ceil(max(1, $size) / self::CHUNK_BYTES);
        return $data;
    }

    /**
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    private function downloadChunk(Context $ctx, array $params): array
    {
        $token = $params['download_id'] ?? null;
        $index = $params['index'] ?? null;
        if (!is_string($token)
            || preg_match('/^[0-9a-f]{64}$/', $token) !== 1
            || !is_int($index) || $index < 0) {
            throw new DomainException('E_VALIDATION');
        }
        $stash = $this->tmpDir . '/dl-' . $token . '.bin';
        $metaPath = $this->tmpDir . '/dl-' . $token . '.json';
        $meta = is_file($metaPath)
            ? json_decode((string) file_get_contents($metaPath), true)
            : null;
        if (!is_array($meta) || !is_file($stash)
            || !hash_equals(
                (string) ($meta['session'] ?? ''),
                hash('sha256', bin2hex($ctx->session['session_hash']))
            )
            || (int) ($meta['expires'] ?? 0) < time()) {
            throw new DomainException('E_NOT_FOUND');
        }
        $size = (int) $meta['size'];
        $chunks = (int) ceil(max(1, $size) / self::CHUNK_BYTES);
        if ($index >= $chunks) {
            throw new DomainException('E_VALIDATION');
        }
        $handle = fopen($stash, 'rb');
        if ($handle === false) {
            throw new DomainException('E_SERVER');
        }
        fseek($handle, $index * self::CHUNK_BYTES);
        $data = (string) fread($handle, self::CHUNK_BYTES);
        fclose($handle);
        $last = $index === $chunks - 1;
        if ($last) {
            @unlink($stash);
            @unlink($metaPath);
        }
        return [
            'index' => $index,
            'data_b64' => base64_encode($data),
            'last' => $last,
        ];
    }

    private function sweepDownloads(): void
    {
        foreach (glob($this->tmpDir . '/dl-*.json') ?: [] as $metaPath) {
            $meta = json_decode((string) @file_get_contents($metaPath), true);
            if (!is_array($meta) || (int) ($meta['expires'] ?? 0) < time()) {
                @unlink($metaPath);
                @unlink(substr($metaPath, 0, -5) . '.bin');
            }
        }
    }

    /** File-backed token bucket: HTTP requests share no process. */
    private function rateAllow(string $sessionKey): bool
    {
        $path = $this->tmpDir . '/rate-' . hash('sha256', $sessionKey)
            . '.json';
        $handle = @fopen($path, 'c+');
        if ($handle === false) {
            return true; // never block the app on rate-file trouble
        }
        flock($handle, LOCK_EX);
        $raw = stream_get_contents($handle);
        $state = is_string($raw) && $raw !== ''
            ? json_decode($raw, true) : null;
        $now = microtime(true);
        $tokens = is_array($state) ? (float) ($state['tokens'] ?? 40) : 40.0;
        $last = is_array($state) ? (float) ($state['last'] ?? $now) : $now;
        $tokens = min(40.0, $tokens + max(0.0, $now - $last) * 20.0);
        $allowed = $tokens >= 1.0;
        if ($allowed) {
            $tokens -= 1.0;
        }
        ftruncate($handle, 0);
        rewind($handle);
        fwrite($handle, (string) json_encode(
            ['tokens' => $tokens, 'last' => $now]
        ));
        flock($handle, LOCK_UN);
        fclose($handle);
        @chmod($path, 0600);
        return $allowed;
    }
}
