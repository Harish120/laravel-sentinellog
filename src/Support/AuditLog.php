<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Support;

/**
 * The switches for writing the authentication log: `enabled`, and
 * `events.login` / `events.logout` / `events.failed` for those entries.
 *
 * They decide what is written, never what is allowed. Brute force
 * protection, the geo-fence, session tracking and the rest have their own
 * switches and keep working with logging off.
 */
final class AuditLog
{
    /**
     * Whether to write to the authentication log, and when $event is given,
     * whether that kind of entry is switched on too.
     */
    public static function enabled(?string $event = null): bool
    {
        if (! config('sentinel-log.enabled', true)) {
            return false;
        }

        return $event === null || (bool) config("sentinel-log.events.{$event}", true);
    }
}
