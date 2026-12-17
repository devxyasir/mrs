<?php
declare(strict_types=1);

namespace Mrs\Domain;

use RuntimeException;

/** Business-rule failure carrying a stable generic error code (SPEC 8.5). */
final class DomainException extends RuntimeException
{
    public function __construct(public string $errorCode)
    {
        parent::__construct($errorCode);
    }
}
