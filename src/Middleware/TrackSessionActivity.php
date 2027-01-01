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
 *  - Detects hijacking on every request, not only at login. Each session is
 *    bound to the device cookie it logged in with; a session cookie replayed
 *    from another browser is reported and, by default, revoked.
 *  - Ends sessions left behind by a password change. A session still holding
 *    the old password is signed out on its next request. When the password
 *    changes during a request, that session stays signed in and every other
 *    session and "remember me" device is signed out.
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

        $tracked = $this->sessions->trackedLogins();

        if ($tracked === []) {
            return $next($request);
        }

        $ended = array_filter($tracked, fn (string $id) => $this->sessions->isRevoked($id));

        $this->enforceDeviceBinding($request, array_diff_key($tracked, $ended));

        [$outdated, $checked] = $this->checkPasswords(array_diff_key($tracked, $ended));

        foreach ($outdated as $guard => $trackingId) {
            // Revoked, not just logged out: every copy of this session cookie
            // must stop working, including one an attacker holds.
            $this->sessions->revoke($trackingId);
            $ended[$guard] = $trackingId;
        }

        $session   = $request->session();
        $interval  = max(0, (int) config('sentinel-log.sessions.touch_interval', 60));
        $lastTouch = (int) $session->get(SessionTrackingService::TOUCHED_KEY, 0);

        if (now()->getTimestamp() - $lastTouch >= $interval) {
            // A missing record means the login was revoked or has expired.
            // Either way it must not keep working.
            $ended += array_filter(
                array_diff_key($tracked, $ended),
                fn (string $id) => ! $this->sessions->touch($id)
            );

            $session->put(SessionTrackingService::TOUCHED_KEY, now()->getTimestamp());
        }

        if ($ended !== []) {
            $this->endLogins($request, array_keys($ended));
        }

        $response = $next($request);

        $this->noticePasswordChanges(array_diff_key($checked, $ended));

        return $response;
    }

    /**
     * Compare each signed-in guard's password with the one this session saw
     * last. Returns the guards whose password has changed since (their
     * sessions are outdated) and, for the rest, the fingerprint they hold now.
     *
     * @param array<string, string> $tracked guard name => tracking ID
     *
     * @return array{0: array<string, string>, 1: array<string, string>} [outdated guard => tracking ID, checked guard => fingerprint]
     */
    private function checkPasswords(array $tracked): array
    {
        $outdated = [];
        $checked  = [];

        foreach ($tracked as $guard => $trackingId) {
            $user = $this->auth->guard($guard)->user();

            if ($user === null) {
                continue;
            }

            $current = $this->sessions->passwordFingerprint($user);
            $stored  = $this->sessions->rememberedPassword($guard);

            $changed = $stored !== null && ! hash_equals($stored, $current);

            // Signed in before this check existed, or the password is the same
            // but the app key was rotated: start from now, under the current key.
            if ($stored === null || ($changed && $this->sessions->fingerprintFromPreviousKey($user, $stored))) {
                $this->sessions->rememberPassword($user, $guard);
            } elseif ($changed) {
                if (config('sentinel-log.sessions.end_on_password_change', true)) {
                    $outdated[$guard] = $trackingId;

                    continue;
                }

                $this->sessions->rememberPassword($user, $guard);
            }

            $checked[$guard] = $current;
        }

        return [$outdated, $checked];
    }

    /**
     * After the request: a guard whose password differs from the start of the
     * request changed it in this request. This session carries on with the
     * new password; every other session and remembered device is signed out.
     *
     * @param array<string, string> $checked guard name => fingerprint at the start of the request
     */
    private function noticePasswordChanges(array $checked): void
    {
        foreach ($checked as $guard => $before) {
            $user = $this->auth->guard($guard)->user();

            if ($user === null) {
                continue;
            }

            $now = $this->sessions->passwordFingerprint($user);

            // Unchanged, or already accounted for during the request (e.g.
            // Auth::logoutOtherDevices(), which re-hashes the same password).
            if (hash_equals($before, $now) || hash_equals((string) $this->sessions->rememberedPassword($guard), $now)) {
                continue;
            }

            $this->sessions->rememberPassword($user, $guard);
            $this->sessions->passwordChanged($user);
        }
    }

    /**
     * @param array<string, string> $tracked guard name => tracking ID
     *
     * @throws AuthenticationException when the session is revoked for hijacking
     */
    private function enforceDeviceBinding(Request $request, array $tracked): void
    {
        if ($tracked === []
            || ! config('sentinel-log.sessions.device_binding', true)
            || ! $this->sessions->deviceBindingBroken($request)) {
            return;
        }

        // One session cookie carries every guard's login, so all of them are
        // exposed and each affected user is told.
        $exposed = false;

        foreach ($tracked as $guard => $trackingId) {
            $user = $this->auth->guard($guard)->user();

            // Not logged in any more: nothing to protect or report.
            if ($user !== null) {
                $this->sessions->reportHijacking($user, $trackingId, $request, 'Session used from a different device');
                $exposed = true;
            }
        }

        if (! $exposed || config('sentinel-log.sessions.binding_action', 'logout') === 'notify') {
            return;
        }

        // Revoke rather than just log out this request: the cookie is
        // compromised, so every copy of it must stop working, including the
        // real user's. They sign in again and get a fresh session.
        foreach ($tracked as $trackingId) {
            $this->sessions->revoke($trackingId);
        }

        $this->endLogins($request, array_keys($tracked));
    }

    /**
     * Log the given guards out. When that ends the login this request relies
     * on, or the last one in the session, hand off to the app's normal
     * unauthenticated handling (a redirect to the login page, or 401 for JSON
     * requests). Otherwise the request carries on: ending the admin login must
     * not interrupt someone using the site through another guard.
     *
     * @param list<string> $guards
     *
     * @throws AuthenticationException
     */
    private function endLogins(Request $request, array $guards): void
    {
        // Read before logging out. The auth middleware sets this to the guard
        // that authenticated the request.
        $current = config('auth.defaults.guard');

        foreach ($guards as $guard) {
            $auth = $this->auth->guard($guard);

            // Token guards (e.g. Sanctum's RequestGuard) have no session to log out of.
            if ($auth instanceof StatefulGuard) {
                $auth->logout();
            }

            $this->sessions->endTracking($guard);
        }

        if ($this->sessions->trackedLogins() === []) {
            $request->session()->invalidate();
            $request->session()->regenerateToken();
        } elseif (! in_array($current, $guards, true)) {
            return;
        }

        throw new AuthenticationException('Your session has been revoked.', $guards);
    }
}
