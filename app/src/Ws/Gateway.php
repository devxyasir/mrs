<?php
declare(strict_types=1);

namespace Mrs\Ws;

use Mrs\Domain\Audit;
use Mrs\Domain\AuthService;
use PDO;

/**
 * Workerman WebSocket gateway (SPEC 2, 8; docs/PROTOCOL.md).
 * Single worker by design (OPEN-DECISIONS #7): per-connection state,
 * rate limits and the 3-connections-per-user cap are process-local,
 * which is correct for fewer than 20 staff users.
 *
 * Run: php app/tools/gateway.php start   (systemd in production)
 * Workerman is a Composer dependency; this class is only loaded there.
 */
final class Gateway
{
    /** @var array<int, int> user_id => open connections */
    private array $connectionsPerUser = [];

    public function __construct(
        private PDO $db,
        private AuthService $auth,
        private Audit $audit,
        private Dispatcher $dispatcher,
        private \OpenSSLAsymmetricKey $signingKey,
        private string $allowedOrigin,
        private mixed $services = null,
        private mixed $fileChunkHandler = null,
    ) {
    }

    public function run(string $listen = 'websocket://127.0.0.1:8081'): void
    {
        if (!class_exists('Workerman\\Worker')) {
            throw new \RuntimeException('workerman not installed');
        }
        $worker = new \Workerman\Worker($listen);
        $worker->count = 1;
        $worker->name = 'mrs-gateway';

        $worker->onConnect = function ($connection): void {
            $connection->mrsState = 'handshake';
            $connection->mrsHandshake = new Handshake(
                $this->signingKey, $this->auth
            );
            $connection->mrsLastActivity = time();
            $connection->mrsStarted = time();
            $connection->send($connection->mrsHandshake->challenge());
        };

        $worker->onWebSocketConnect = function ($connection, $header): void {
            // Exact Origin allowlist (SPEC 8.3.1). $header is the HTTP
            // request header block in Workerman 5.
            $origin = null;
            if (preg_match('/^Origin:\s*(.+)$/mi', (string) $header, $m)) {
                $origin = trim($m[1]);
            }
            if ($origin !== $this->allowedOrigin) {
                $connection->close();
            }
        };

        $worker->onMessage = function ($connection, $data): void {
            $connection->mrsLastActivity = time();
            try {
                $this->handle($connection, (string) $data);
            } catch (\Throwable) {
                // Generic close, no detail (SPEC 8.4).
                $connection->close();
            }
        };

        $worker->onClose = function ($connection): void {
            if (isset($connection->mrsUserId)) {
                $uid = (int) $connection->mrsUserId;
                $this->connectionsPerUser[$uid] =
                    max(0, ($this->connectionsPerUser[$uid] ?? 1) - 1);
            }
        };

        // Idle (15 min), rekey age (30 min) and session validity sweep.
        $worker->onWorkerStart = function () use ($worker): void {
            \Workerman\Timer::add(30, function () use ($worker): void {
                $now = time();
                foreach ($worker->connections as $connection) {
                    $idle = $now - (int) ($connection->mrsLastActivity ?? $now);
                    $age = $now - (int) ($connection->mrsStarted ?? $now);
                    if ($idle > 900 || $age > 1800) {
                        $connection->close();
                        continue;
                    }
                    if (($connection->mrsState ?? '') === 'open'
                        && isset($connection->mrsContext)
                        && !$connection->mrsContext->refreshSession()) {
                        // Session died: close within the sweep (SPEC 9).
                        $connection->close();
                        continue;
                    }
                    if (($connection->mrsState ?? '') === 'open'
                        && isset($connection->mrsCipher)) {
                        $connection->send($connection->mrsCipher->encrypt(
                            FrameCipher::TYPE_PING,
                            (string) $now
                        ));
                    }
                }
            });
        };

        \Workerman\Worker::runAll();
    }

    /** Stream a download as 0x15 chunks, then delete the temp file. */
    private function sendStream(object $connection, StreamResult $stream): void
    {
        $handle = fopen($stream->tempPath, 'rb');
        if ($handle === false) {
            @unlink($stream->tempPath);
            throw new \RuntimeException('download stream unavailable');
        }
        $fileId = hex2bin($stream->fileIdHex);
        $index = 0;
        try {
            while (!feof($handle)) {
                $chunk = fread($handle, 65536);
                if ($chunk === false || $chunk === '') {
                    break;
                }
                $header = $fileId . pack('N', $index);
                $connection->send($connection->mrsCipher->encrypt(
                    FrameCipher::TYPE_FILE_CHUNK,
                    $header . $chunk
                ));
                $index++;
            }
        } finally {
            fclose($handle);
            @unlink($stream->tempPath);
        }
    }

    private function handle(object $connection, string $data): void
    {
        $state = $connection->mrsState ?? 'handshake';

        if ($state === 'handshake') {
            $result = $connection->mrsHandshake->handleClientHello($data);
            $session = $result['session'];
            $uid = (int) $session['user_id'];
            if (($this->connectionsPerUser[$uid] ?? 0) >= 3) {
                throw new \RuntimeException('too many connections');
            }
            $this->connectionsPerUser[$uid] =
                ($this->connectionsPerUser[$uid] ?? 0) + 1;
            $connection->mrsUserId = $uid;
            $connection->mrsCipher = $result['cipher'];
            $connection->mrsExpectedFinished = $result['expected_finished'];
            $ip = method_exists($connection, 'getRemoteIp')
                ? (string) $connection->getRemoteIp() : '127.0.0.1';
            $connection->mrsContext = new Context(
                $session, $ip, $this->db, $this->audit, $this->auth,
                $this->services
            );
            $connection->mrsRateLimiter = new RateLimiter();
            $connection->mrsState = 'finished';
            $connection->send($result['reply']);
            return;
        }

        $frame = $connection->mrsCipher->decrypt($data);
        if ($connection->mrsCipher->framesSent() > 1048576) {
            throw new \RuntimeException('rekey required');
        }

        if ($state === 'finished') {
            if ($frame['type'] !== FrameCipher::TYPE_FINISHED
                || !Handshake::verifyClientFinished(
                    $frame['plaintext'],
                    (string) $connection->mrsExpectedFinished
                )) {
                throw new \RuntimeException('finished mismatch');
            }
            $connection->mrsState = 'open';
            return;
        }

        if ($frame['type'] === FrameCipher::TYPE_PONG) {
            return;
        }
        if ($frame['type'] === FrameCipher::TYPE_FILE_CHUNK) {
            if ($this->fileChunkHandler === null) {
                throw new \RuntimeException('file chunks unavailable');
            }
            ($this->fileChunkHandler)(
                $connection->mrsContext, $frame['plaintext']
            );
            return;
        }
        if ($frame['type'] !== FrameCipher::TYPE_REQUEST) {
            throw new \RuntimeException('unexpected frame type');
        }
        [$response, $stream] = $this->dispatcher->dispatchWithStream(
            $connection->mrsContext,
            $frame['plaintext'],
            $connection->mrsRateLimiter
        );
        $connection->send($connection->mrsCipher->encrypt(
            FrameCipher::TYPE_RESPONSE, $response
        ));
        if ($stream !== null) {
            $this->sendStream($connection, $stream);
        }
    }
}
