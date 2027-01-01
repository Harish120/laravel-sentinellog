<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Events;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Queue\SerializesModels;

/**
 * A request from a country outside geo_fencing.allowed_countries was refused.
 * Dispatched once per visitor and account per window, like the audit log entry.
 */
class GeoFenceBlocked implements SecurityEvent
{
    use SerializesModels;

    public function __construct(
        /** Null when no account is known, for example on route middleware. */
        public readonly ?Authenticatable $user,
        public readonly string $ip,
        /** @var array<string, mixed> */
        public readonly array $location,
    ) {}
}
