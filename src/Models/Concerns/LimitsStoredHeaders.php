<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Models\Concerns;

use Harryes\SentinelLog\Services\DeviceFingerprintService;

/**
 * Caps the stored User-Agent. It is attacker-controlled and written on every
 * login attempt, failed ones included, so without a cap each row can carry
 * as much as the web server lets a header be (often 8 KB or more).
 */
trait LimitsStoredHeaders
{
    public function setUserAgentAttribute(?string $value): void
    {
        $this->attributes['user_agent'] = DeviceFingerprintService::limit($value);
    }
}
