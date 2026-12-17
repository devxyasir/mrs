<?php
declare(strict_types=1);

namespace Mrs\Crypto;

use RuntimeException;

/** Generic crypto failure. Messages must never contain plaintext or keys. */
final class CryptoException extends RuntimeException
{
}
