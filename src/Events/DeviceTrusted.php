<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Events;

use Harryes\SentinelLog\Models\TrustedDevice;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Queue\SerializesModels;

/**
 * A user chose to trust a browser, so it will skip the 2FA challenge until
 * the trust expires. Useful for telling the user, e.g. "a new device can now
 * sign in without a code".
 */
class DeviceTrusted implements SecurityEvent
{
    use SerializesModels;

    public function __construct(
        public readonly Authenticatable $user,
        public readonly TrustedDevice $device,
    ) {}
}
