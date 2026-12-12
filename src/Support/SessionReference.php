<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Support;

/**
 * A stable, non-reversible stand-in for a session ID, for anything that
 * leaves the application (webhooks, the notifications table). The same
 * session always gives the same reference, so alerts can be correlated with
 * each other and with your own records (SessionReference::for($log->session_id)),
 * but the reference cannot be turned back into a usable session ID.
 */
final class SessionReference
{
    public static function for(?string $sessionId): ?string
    {
        if ($sessionId === null || $sessionId === '') {
            return null;
        }

        return substr(hash_hmac('sha256', $sessionId, 'sentinel-log.session-ref|' . config('app.key')), 0, 16);
    }
}
