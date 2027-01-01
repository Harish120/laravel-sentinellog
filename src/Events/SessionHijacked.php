<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Events;

use Harryes\SentinelLog\Models\AuthenticationLog;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Queue\SerializesModels;

/**
 * A session looked like it was being used from another browser. The log holds
 * the suspicious request. Dispatched whether or not the hijacking alert is
 * turned on.
 */
class SessionHijacked implements SecurityEvent
{
    use SerializesModels;

    public function __construct(
        public readonly Authenticatable $user,
        public readonly AuthenticationLog $log,
        public readonly string $reason,
    ) {}
}
