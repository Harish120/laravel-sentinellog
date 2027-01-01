<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Events;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Queue\SerializesModels;

/**
 * An account reached a failed-login limit and is now refused (HTTP 429).
 *
 * With `acrossIps` false it reached the limit from one IP and is refused from
 * that IP; dispatched once per window. With `acrossIps` true it reached
 * `account_threshold` across all IPs and is refused from browsers that haven't
 * signed in to it before; dispatched once per series of locks.
 */
class AccountThrottled implements SecurityEvent
{
    use SerializesModels;

    public function __construct(
        /** Null when the submitted username doesn't match any account. */
        public readonly ?Authenticatable $user,
        public readonly string $ip,
        public readonly int $attempts,
        public readonly bool $acrossIps = false,
    ) {}
}
