<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Events;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Queue\SerializesModels;

/**
 * A user passed 2FA with a recovery code. A good moment to tell them, and to
 * suggest new codes when few are left.
 */
class RecoveryCodeUsed implements SecurityEvent
{
    use SerializesModels;

    public function __construct(
        public readonly Authenticatable $user,
        public readonly int $remaining,
    ) {}
}
