<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Events;

use Illuminate\Contracts\Auth\Authenticatable;

/**
 * An account reached the failed-login limit from one IP and is now refused
 * (HTTP 429) from that IP. Dispatched once per window.
 */
class AccountThrottled implements SecurityEvent
{
    public function __construct(
        /** Null when the submitted username doesn't match any account. */
        public readonly ?Authenticatable $user,
        public readonly string $ip,
        public readonly int $attempts,
    ) {}
}
