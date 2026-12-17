<?php
declare(strict_types=1);

namespace Mrs\Ws;

use Mrs\Crypto\CryptoException;

/**
 * Encrypted frames (SPEC 8.4, docs/PROTOCOL.md).
 * [1B version][1B type][8B counter BE][AES-256-GCM ct||tag]
 * Counter nonces, strict +1 sequence; any failure throws and the
 * gateway closes the connection without detail.
 */
final class FrameCipher
{
    public const VERSION = 1;
    public const MAX_FRAME_BYTES = 262144; // 256 KiB
    public const TYPE_FINISHED = 0x10;
    public const TYPE_REQUEST = 0x11;
    public const TYPE_RESPONSE = 0x12;
    public const TYPE_PING = 0x13;
    public const TYPE_PONG = 0x14;
    public const TYPE_FILE_CHUNK = 0x15;

    private int $sendCounter = 0;
    private int $receiveCounter = 0;

    /**
     * @param string $sendKey 32-byte AES key for our direction
     * @param string $receiveKey 32-byte AES key for the peer direction
     * @param string $transcriptHash 32-byte session binding for AAD
     * @param bool $isServer server sends with s2c prefix, client with c2s
     */
    public function __construct(
        private string $sendKey,
        private string $receiveKey,
        private string $transcriptHash,
        private bool $isServer,
    ) {
        if (strlen($sendKey) !== 32 || strlen($receiveKey) !== 32
            || strlen($transcriptHash) !== 32) {
            throw new CryptoException('invalid frame keys');
        }
    }

    public function framesSent(): int
    {
        return $this->sendCounter;
    }

    public function encrypt(int $type, string $plaintext): string
    {
        $this->sendCounter++;
        $counter = self::counterBytes($this->sendCounter);
        $direction = $this->isServer ? 2 : 1;
        $nonce = pack('N', $direction) . $counter;
        $aad = self::aad($type, $counter, $this->transcriptHash, $direction);
        $tag = '';
        $ct = openssl_encrypt(
            $plaintext,
            'aes-256-gcm',
            $this->sendKey,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag,
            $aad,
            16
        );
        if (!is_string($ct) || strlen($tag) !== 16) {
            throw new CryptoException('frame encryption failed');
        }
        $frame = chr(self::VERSION) . chr($type) . $counter . $ct . $tag;
        if (strlen($frame) > self::MAX_FRAME_BYTES) {
            throw new CryptoException('frame too large');
        }
        return $frame;
    }

    /** @return array{type: int, plaintext: string} */
    public function decrypt(string $frame): array
    {
        $length = strlen($frame);
        if ($length < 10 + 16 || $length > self::MAX_FRAME_BYTES
            || ord($frame[0]) !== self::VERSION) {
            throw new CryptoException('invalid frame');
        }
        $type = ord($frame[1]);
        $counterBytes = substr($frame, 2, 8);
        $counter = self::counterValue($counterBytes);
        if ($counter !== $this->receiveCounter + 1) {
            // Replay, reorder, or gap (SPEC 8.4): close.
            throw new CryptoException('frame counter error');
        }
        $direction = $this->isServer ? 1 : 2;
        $nonce = pack('N', $direction) . $counterBytes;
        $aad = self::aad($type, $counterBytes, $this->transcriptHash, $direction);
        $ct = substr($frame, 10, $length - 10 - 16);
        $tag = substr($frame, $length - 16);
        $pt = openssl_decrypt(
            $ct,
            'aes-256-gcm',
            $this->receiveKey,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag,
            $aad
        );
        if (!is_string($pt)) {
            throw new CryptoException('frame decryption failed');
        }
        $this->receiveCounter = $counter;
        return ['type' => $type, 'plaintext' => $pt];
    }

    public static function aad(
        int $type,
        string $counterBytes,
        string $transcriptHash,
        int $direction
    ): string {
        return chr(self::VERSION) . chr($type) . $counterBytes
            . $transcriptHash . chr($direction);
    }

    public static function counterBytes(int $counter): string
    {
        return pack('NN', ($counter >> 32) & 0xFFFFFFFF, $counter & 0xFFFFFFFF);
    }

    private static function counterValue(string $bytes): int
    {
        $parts = unpack('Nhi/Nlo', $bytes);
        if (!is_array($parts) || $parts['hi'] !== 0) {
            // Counters beyond 2^32 never occur before rekey (2^20 cap).
            throw new CryptoException('frame counter error');
        }
        return (int) $parts['lo'];
    }

    /**
     * Derive directional + finished keys from the ECDH secret
     * (docs/PROTOCOL.md). Returns [k_c2s, k_s2c, finished_c, finished_s]
     * where finished_* are the MAC values to send/verify.
     * @return array{0: string, 1: string, 2: string, 3: string}
     */
    public static function deriveKeys(
        string $ecdhSecret,
        string $transcriptHash
    ): array {
        $derive = static fn (string $info): string => hash_hkdf(
            'sha256', $ecdhSecret, 32, $info, $transcriptHash
        );
        return [
            $derive('mrs-v1 c2s'),
            $derive('mrs-v1 s2c'),
            hash_hmac('sha256', $transcriptHash, $derive('mrs-v1 finished c'), true),
            hash_hmac('sha256', $transcriptHash, $derive('mrs-v1 finished s'), true),
        ];
    }

    public static function transcriptHash(
        string $serverPub,
        string $serverRandom,
        string $clientPub,
        string $clientRandom
    ): string {
        return hash(
            'sha256',
            'mrs-v1 transcript' . $serverPub . $serverRandom
                . $clientPub . $clientRandom,
            true
        );
    }
}
