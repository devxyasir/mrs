<?php
declare(strict_types=1);

namespace Mrs\Ws;

/** Token bucket (SPEC 8.7): 20 req/s, burst 40, per connection. */
final class RateLimiter
{
    private float $tokens;
    private float $lastRefill;

    public function __construct(
        private float $ratePerSecond = 20.0,
        private float $burst = 40.0,
    ) {
        $this->tokens = $burst;
        $this->lastRefill = microtime(true);
    }

    public function allow(?float $now = null): bool
    {
        $now ??= microtime(true);
        $elapsed = max(0.0, $now - $this->lastRefill);
        $this->tokens = min(
            $this->burst,
            $this->tokens + $elapsed * $this->ratePerSecond
        );
        $this->lastRefill = $now;
        if ($this->tokens < 1.0) {
            return false;
        }
        $this->tokens -= 1.0;
        return true;
    }
}
