<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Support;

/**
 * Non-reversible stand-ins for session IDs.
 *
 * trackingId() is what the package stores in its tables and in the session:
 * a keyed hash of the session ID, so a leaked database or backup holds no
 * session IDs that could be used to take over a session.
 *
 * for() is a shorter reference for anything that leaves the application
 * (webhooks, the notifications table). The same session always gives the
 * same reference, so alerts can be correlated with each other and with your
 * own records (SessionReference::for($log->session_id)).
 */
final class SessionReference
{
    /**
     * The ID a login is tracked and logged under: an HMAC of the session ID
     * keyed with the app key. A value that already is one is returned as it
     * is, so passing a tracking ID again is harmless. Laravel's session IDs
     * are 40 letters and digits, so they can't be mistaken for one.
     */
    public static function trackingId(string $sessionId): string
    {
        if (self::isTrackingId($sessionId)) {
            return $sessionId;
        }

        return hash_hmac('sha256', $sessionId, 'sentinel-log.session-id|' . config('app.key'));
    }

    public static function isTrackingId(string $value): bool
    {
        return preg_match('/\A[0-9a-f]{64}\z/', $value) === 1;
    }

    public static function for(?string $sessionId): ?string
    {
        if ($sessionId === null || $sessionId === '') {
            return null;
        }

        return substr(hash_hmac('sha256', $sessionId, 'sentinel-log.session-ref|' . config('app.key')), 0, 16);
    }
}
