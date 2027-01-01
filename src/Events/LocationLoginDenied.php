<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Events;

use Harryes\SentinelLog\Models\LocationVerification;
use Illuminate\Queue\SerializesModels;

/**
 * A user clicked "No, deny this login" for a login from a new location. The
 * session has already been revoked. A good moment to ask them to change their
 * password.
 */
class LocationLoginDenied implements SecurityEvent
{
    use SerializesModels;

    public function __construct(
        public readonly LocationVerification $verification,
    ) {}
}
