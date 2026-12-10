<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Middleware;

use Closure;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Http\Request;

/**
 * Keeps tracked sessions honest after login:
 *
 *  - Enforces revocation. When a session is revoked (e.g. the user clicked
 *    "deny this login"), its next request is logged out, whatever the session driver.
 *  - Refreshes last_activity at most once per `sessions.touch_interval`
 *    seconds, so active sessions keep counting toward `max_active` and
 *    idle ones age out instead of holding a slot forever.
 *
 * Added to the `web` group automatically when `sessions.track_activity`
 * is true. Requests from guests or untracked sessions cost one session read.
 */
class TrackSessionActivity
{
    public function __construct(
        private SessionTrackingService $sessions,
        private AuthFactory $auth,
    ) {}

    public function handle(Request $request, Closure $next): mixed
    {
        if (! config('sentinel-log.sessions.enabled', true) || ! $request->hasSession()) {
            return $next($request);
        }

        $session = $request->session();
        $trackingId = $session->get(SessionTrackingService::TRACKING_KEY);

        if (! is_string($trackingId) || $trackingId === '') {
            return $next($request);
        }

        if ($this->sessions->isRevoked($trackingId)) {
            $this->endSession($request);
        }

        $interval = max(0, (int) config('sentinel-log.sessions.touch_interval', 60));
        $lastTouch = (int) $session->get(SessionTrackingService::TOUCHED_KEY, 0);

        if (now()->getTimestamp() - $lastTouch >= $interval) {
            // A missing record means the session was revoked or has expired.
            // Either way it must not keep working.
            if (! $this->sessions->touch($trackingId)) {
                $this->endSession($request);
            }

            $session->put(SessionTrackingService::TOUCHED_KEY, now()->getTimestamp());
        }

        return $next($request);
    }

    /**
     * Log the session out and hand off to the app's normal unauthenticated
     * handling (a redirect to the login page, or 401 for JSON requests).
     *
     * @throws AuthenticationException
     */
    private function endSession(Request $request): never
    {
        $guard = $request->session()->get(SessionTrackingService::GUARD_KEY);
        $guard = is_string($guard) && $guard !== '' ? $guard : null;

        // Forget the tracking keys first so the Logout listener does not try to
        // clean up a record that is already gone.
        $request->session()->forget([
            SessionTrackingService::TRACKING_KEY,
            SessionTrackingService::GUARD_KEY,
            SessionTrackingService::TOUCHED_KEY,
        ]);

        $auth = $this->auth->guard($guard);

        // Token guards (e.g. Sanctum's RequestGuard) have no session to log out of.
        if ($auth instanceof StatefulGuard) {
            $auth->logout();
        }

        $request->session()->invalidate();
        $request->session()->regenerateToken();

        throw new AuthenticationException('Your session has been revoked.', array_filter([$guard]));
    }
}
