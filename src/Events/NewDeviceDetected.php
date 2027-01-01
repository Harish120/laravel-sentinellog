<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Events;

use Harryes\SentinelLog\Models\AuthenticationLog;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Queue\SerializesModels;

/**
 * A user logged in from a browser they haven't used before. Dispatched
 * whether or not the new-device alert is turned on.
 */
class NewDeviceDetected implements SecurityEvent
{
    use SerializesModels;

    public function __construct(
        public readonly Authenticatable $user,
        public readonly AuthenticationLog $log,
    ) {}
}
