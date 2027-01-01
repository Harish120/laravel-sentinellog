<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Events;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Queue\SerializesModels;

/**
 * A user entered too many wrong 2FA codes and every code is refused until the
 * lockout ends. Dispatched once per lockout.
 */
class TwoFactorLockedOut implements SecurityEvent
{
    use SerializesModels;

    public function __construct(
        public readonly Authenticatable $user,
        public readonly int $secondsUntilUnlocked,
    ) {}
}
