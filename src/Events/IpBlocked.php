<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Events;

use Harryes\SentinelLog\Models\BlockedIp;

/**
 * An IP (or IPv6 network) was blocked after too many failed logins across
 * any accounts, which usually means password spraying.
 */
class IpBlocked implements SecurityEvent
{
    public function __construct(
        public readonly string $ip,
        public readonly BlockedIp $block,
    ) {}
}
