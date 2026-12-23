<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Support;

use Harryes\SentinelLog\Events\SecurityEvent;
use Throwable;

final class SecurityEvents
{
    /**
     * Dispatch an event without letting a failing listener change what the
     * package does. The error is reported, and the login is still refused or
     * allowed exactly as it would have been.
     */
    public static function dispatch(SecurityEvent $event): void
    {
        try {
            event($event);
        } catch (Throwable $e) {
            report($e);
        }
    }
}
