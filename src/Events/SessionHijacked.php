<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Events;

use Harryes\SentinelLog\Models\AuthenticationLog;
use Illuminate\Contracts\Auth\Authenticatable;

/**
 * A session looked like it was being used from another browser, or a new
 * login didn't match the user's other sessions. The log holds the suspicious
 * request. Dispatched whether or not the hijacking alert is turned on.
 */
class SessionHijacked implements SecurityEvent
{
    public function __construct(
        public readonly Authenticatable $user,
        public readonly AuthenticationLog $log,
        public readonly string $reason,
    ) {}
}
