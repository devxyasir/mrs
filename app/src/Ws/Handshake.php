<?php
declare(strict_types=1);

namespace Mrs\Ws;

use Mrs\Crypto\CryptoException;
use Mrs\Domain\AuthService;

/**
 * Server handshake state machine (docs/PROTOCOL.md). Transport-agnostic:
 * the Workerman gateway feeds it binary messages and sends its replies.
 */
final class Handshake
{
    public const MSG_CHALLENGE = 0x01;
    public const MSG_CLIENT_HELLO = 0x02;
    public const MSG_SERVER_FINISHED = 0x03;

    private \OpenSSLAsymmetricKey $ephemeralPrivate;
    private string $serverPub;
    private string $serverRandom;
    private bool $challengeSent = false;

    public function __construct(
        private \OpenSSLAsymmetricKey $signingKey,
        private AuthService $auth,
    ) {
        $pair = EcKey::generate();
        $this->ephemeralPrivate = $pair['private'];
        $this->serverPub = $pair['public_raw'];
        $this->serverRandom = random_bytes(32);
    }

    /** First message to send on connect. */
    public function challenge(): string
    {
        if ($this->challengeSent) {
            throw new CryptoException('handshake state error');
        }
        $this->challengeSent = true;
        $sig = EcKey::signRaw(
            'mrs-v1 challenge' . $this->serverPub . $this->serverRandom,
            $this->signingKey
        );
        return chr(self::MSG_CHALLENGE) . (string) json_encode([
            'server_pub' => base64_encode($this->serverPub),
            'server_random' => base64_encode($this->serverRandom),
            'sig' => base64_encode($sig),
        ]);
    }

    /**
     * Process ClientHello. On success returns the session, the frame
     * cipher, the ServerFinished message to send, and the expected
     * client Finished MAC. Any failure throws (close, no detail).
     *
     * @return array{session: array<string, mixed>, cipher: FrameCipher,
     *               reply: string, expected_finished: string}
     */
    public function handleClientHello(string $message): array
    {
        if (!$this->challengeSent || $message === ''
            || ord($message[0]) !== self::MSG_CLIENT_HELLO
            || strlen($message) > 4096) {
            throw new CryptoException('handshake failed');
        }
        $data = json_decode(substr($message, 1), true);
        if (!is_array($data)) {
            throw new CryptoException('handshake failed');
        }
        $ticketId = $data['ticket_id'] ?? null;
        $clientPub = isset($data['client_pub']) && is_string($data['client_pub'])
            ? base64_decode($data['client_pub'], true) : false;
        $clientRandom = isset($data['client_random'])
            && is_string($data['client_random'])
            ? base64_decode($data['client_random'], true) : false;
        $proof = isset($data['proof']) && is_string($data['proof'])
            ? base64_decode($data['proof'], true) : false;
        if (!is_string($ticketId) || !is_string($clientPub)
            || strlen($clientPub) !== 65 || !is_string($clientRandom)
            || strlen($clientRandom) !== 32 || !is_string($proof)
            || strlen($proof) !== 32) {
            throw new CryptoException('handshake failed');
        }

        $transcript = $this->serverPub . $this->serverRandom
            . $clientPub . $clientRandom;
        $session = $this->auth->consumeWsTicketProof(
            $ticketId, $proof, $transcript
        );
        if ($session === null) {
            throw new CryptoException('handshake failed');
        }

        $secret = EcKey::derive($clientPub, $this->ephemeralPrivate);
        $transcriptHash = FrameCipher::transcriptHash(
            $this->serverPub, $this->serverRandom, $clientPub, $clientRandom
        );
        [$kC2s, $kS2c, $finishedC, $finishedS] =
            FrameCipher::deriveKeys($secret, $transcriptHash);

        $reply = chr(self::MSG_SERVER_FINISHED) . (string) json_encode([
            'finished' => base64_encode($finishedS),
        ]);
        return [
            'session' => $session,
            'cipher' => new FrameCipher($kS2c, $kC2s, $transcriptHash, true),
            'reply' => $reply,
            'expected_finished' => $finishedC,
        ];
    }

    /** Verify the client's first encrypted Finished frame plaintext. */
    public static function verifyClientFinished(
        string $plaintext,
        string $expectedFinished
    ): bool {
        $data = json_decode($plaintext, true);
        if (!is_array($data) || !isset($data['finished'])
            || !is_string($data['finished'])) {
            return false;
        }
        $given = base64_decode($data['finished'], true);
        return is_string($given) && hash_equals($expectedFinished, $given);
    }
}
