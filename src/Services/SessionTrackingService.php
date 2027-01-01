<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Services;

use Harryes\SentinelLog\Support\NotificationFormatter;
use Harryes\SentinelLog\Support\AuditLog;
use Carbon\CarbonInterface;
use Exception;
use Harryes\SentinelLog\Support\SecurityEvents;
use Harryes\SentinelLog\Events\PasswordChanged;
use Harryes\SentinelLog\Events\SessionHijacked;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Notifications\PasswordChangedAlert;
use Harryes\SentinelLog\Notifications\SessionHijackingDetected;
use Illuminate\Contracts\Auth\Authenticatable;
use Harryes\SentinelLog\Support\SessionReference;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Str;
use Throwable;

class SessionTrackingService
{
    /**
     * Session data key mapping each guard to the ID its login was tracked under.
     *
     * Most auth scaffolding (Breeze, Fortify, Jetstream) calls
     * $request->session()->regenerate() right after Auth::attempt(), which is
     * after the Login event fired. The session ID at tracking time is stale
     * moments later, but session *data* survives regeneration. Storing the
     * tracking ID in the session lets logout, revocation and the activity
     * middleware always find the right record.
     *
     * It is kept per guard because one browser session can be signed in on
     * several guards (e.g. web and admin), each with its own record. Logging
     * out of one must not stop the others from being tracked.
     */
    public const TRACKED_KEY = 'sentinel_log.tracked';

    /**
     * Session data key holding when last_activity was last written.
     */
    public const TOUCHED_KEY = 'sentinel_log.touched_at';

    /**
     * Session data key holding a hash of the device token this session logged
     * in with. A stolen session cookie replayed from another browser arrives
     * without that token (or with a different one), which is how hijacking
     * is detected after login, not only at it.
     */
    public const BINDING_KEY = 'sentinel_log.device_binding';

    /**
     * Session data key set once the browser has been seen sending the bound
     * token. Until then a missing token is tolerated: the cookie may simply
     * not have reached the browser yet.
     */
    public const BINDING_CONFIRMED_KEY = 'sentinel_log.device_binding_confirmed';

    /**
     * Session data key mapping each guard to an HMAC of the password hash its
     * user had when this session last checked it. When the user's password
     * changes, sessions still holding the old value are signed out. Only the
     * HMAC is kept, so the session store never holds the password hash.
     */
    public const PASSWORD_KEY = 'sentinel_log.password';

    protected Request $request;

    protected DeviceFingerprintService $fingerprintService;

    protected GeolocationService $geoService;

    public function __construct(Request $request, DeviceFingerprintService $fingerprintService, GeolocationService $geoService)
    {
        $this->request = $request;
        $this->fingerprintService = $fingerprintService;
        $this->geoService = $geoService;
    }

    /**
     * Track or update a session, enforcing max session limit.
     * Returns null when session tracking is disabled.
     *
     * @throws Exception when the max active session limit is reached
     */
    public function track(Authenticatable $authenticatable, ?string $guard = null): ?SentinelSession
    {
        if (! config('sentinel-log.sessions.enabled', true)) {
            return null;
        }

        $session     = session();
        $sessionId   = SessionReference::trackingId($session->getId());
        $guard       = $this->guardName($guard);
        $previousId  = $this->trackedLogins()[$guard] ?? null;
        // Null or 0 (the default) means no limit.
        $maxSessions = (int) config('sentinel-log.sessions.max_active');
        $fingerprint = $this->fingerprintService->generate();
        $location    = $this->geoService->getLocation($this->request->ip());

        $record = DB::transaction(function () use ($authenticatable, $sessionId, $previousId, $maxSessions, $fingerprint, $location) {
            // Logging in again on the same guard replaces that guard's earlier
            // login, so its record must not keep occupying a slot, whichever
            // user it belonged to.
            if ($previousId !== null && $previousId !== $sessionId) {
                SentinelSession::where('session_id', $previousId)->delete();
            }

            if ($maxSessions > 0) {
                // Lock rows for this user to prevent concurrent logins bypassing the limit.
                // Only sessions active within the session lifetime count: a session
                // that simply expired (browser closed, no logout) must not hold a
                // slot forever, or the user is eventually locked out for good.
                $activeSessionIds = $this->queryFor($authenticatable)
                    ->where('last_activity', '>=', $this->staleBefore())
                    ->lockForUpdate()
                    ->pluck('session_id');

                $activeSessions = $activeSessionIds->reject(fn ($id) => $id === $sessionId)->count();

                if ($activeSessions >= $maxSessions) {
                    throw new Exception('Maximum active sessions exceeded');
                }
            }

            return SentinelSession::updateOrCreate(
                ['session_id' => $sessionId],
                [
                    'authenticatable_id'   => $authenticatable->getKey(),
                    'authenticatable_type' => get_class($authenticatable),
                    'ip_address'           => $this->request->ip(),
                    'user_agent'           => $this->request->userAgent(),
                    'device_info'          => $fingerprint,
                    'location'             => $location,
                    'last_activity'        => now(),
                ]
            );
        });

        $session->put(self::TRACKED_KEY, [$guard => $sessionId] + $this->trackedLogins());
        $session->put(self::TOUCHED_KEY, now()->getTimestamp());
        $this->rememberPassword($authenticatable, $guard);

        // The raw token: $fingerprint only carries its hash, for storage.
        $token = $this->fingerprintService->token();
        if ($token !== '') {
            $session->put(self::BINDING_KEY, $this->bindingHash($token));
            // Already confirmed when the browser sent this token with the
            // login request itself (a returning device).
            $session->put(self::BINDING_CONFIRMED_KEY, $this->fingerprintService->tokenFrom($this->request) === $token);
        }

        return $record;
    }

    /**
     * The tracking ID of every guard signed in and tracked in this session.
     *
     * @return array<string, string> guard name => tracking ID
     */
    public function trackedLogins(): array
    {
        if (! app()->bound('session')) {
            return [];
        }

        $stored = array_filter(
            (array) session()->get(self::TRACKED_KEY, []),
            fn ($id) => is_string($id) && $id !== ''
        );

        $tracked = array_map(fn (string $id) => SessionReference::trackingId($id), $stored);

        // Logins tracked before 1.6.0 kept the raw session ID. Switch them to
        // the hash, keeping a revocation that was made under the raw ID.
        if ($tracked !== $stored) {
            foreach ($stored as $guard => $id) {
                if ($tracked[$guard] !== $id && Cache::has('sentinel_session_revoked_' . hash('sha256', $id))) {
                    $this->flagRevoked($tracked[$guard]);
                }
            }

            session()->put(self::TRACKED_KEY, $tracked);
        }

        return $tracked;
    }

    /**
     * The ID a guard's login was tracked under (the default guard when none is
     * given), which stays stable even after the framework regenerates the real
     * session ID. Falls back to the live session ID for logins that were not
     * tracked, or were tracked before this key existed.
     */
    public function currentTrackingId(?string $guard = null): ?string
    {
        if (! app()->bound('session')) {
            return null;
        }

        return $this->trackedLogins()[$this->guardName($guard)] ?? SessionReference::trackingId(session()->getId());
    }

    /**
     * Stop tracking a guard's login: delete its record and forget it in this
     * session. Logins on other guards stay tracked.
     */
    public function endTracking(?string $guard = null): void
    {
        if (! app()->bound('session')) {
            return;
        }

        $tracked = $this->trackedLogins();
        $guard   = $this->guardName($guard);

        if (isset($tracked[$guard])) {
            $this->terminate($tracked[$guard]);
        } elseif ($tracked === []) {
            // Logged in before tracking IDs were kept in the session. Not done
            // when other guards are tracked: the live ID could be one of theirs.
            $this->terminate(SessionReference::trackingId(session()->getId()));
        }

        unset($tracked[$guard]);

        if ($tracked === []) {
            session()->forget([self::TRACKED_KEY, self::TOUCHED_KEY, self::BINDING_KEY, self::BINDING_CONFIRMED_KEY, self::PASSWORD_KEY]);
        } else {
            session()->put(self::TRACKED_KEY, $tracked);
            session()->put(self::PASSWORD_KEY, array_diff_key((array) session()->get(self::PASSWORD_KEY, []), [$guard => true]));
        }
    }

    /**
     * An HMAC of the user's current password hash, keyed with the app key.
     * It changes whenever the password does, and can't be turned back into
     * the hash.
     */
    public function passwordFingerprint(Authenticatable $user): string
    {
        return hash_hmac('sha256', (string) $user->getAuthPassword(), (string) config('app.key'));
    }

    /**
     * Whether a stored fingerprint was made from the user's current password
     * with a key in `app.previous_keys`. Rotating the app key the way Laravel
     * recommends must not look like every user changed their password.
     */
    public function fingerprintFromPreviousKey(Authenticatable $user, string $stored): bool
    {
        foreach ((array) config('app.previous_keys', []) as $key) {
            if (is_string($key) && $key !== '' && hash_equals(hash_hmac('sha256', (string) $user->getAuthPassword(), $key), $stored)) {
                return true;
            }
        }

        return false;
    }

    /**
     * The password fingerprint this session holds for a guard, or null for a
     * session that signed in before fingerprints were kept.
     */
    public function rememberedPassword(string $guard): ?string
    {
        $stored = ((array) session()->get(self::PASSWORD_KEY, []))[$guard] ?? null;

        return is_string($stored) && $stored !== '' ? $stored : null;
    }

    /**
     * Record the user's current password fingerprint for a guard in this session.
     */
    public function rememberPassword(Authenticatable $user, ?string $guard = null): void
    {
        session()->put(
            self::PASSWORD_KEY,
            [$this->guardName($guard) => $this->passwordFingerprint($user)] + (array) session()->get(self::PASSWORD_KEY, [])
        );
    }

    /**
     * The user signed out their other devices with Auth::logoutOtherDevices(),
     * which re-hashes their (unchanged) password. End the other sessions and
     * "remember me", and take the new hash as this session's, so the re-hash
     * isn't reported as a password change.
     */
    public function otherDevicesLoggedOut(Authenticatable $user, ?string $guard = null): void
    {
        $this->rememberPassword($user, $guard);
        $this->revokeOtherSessions($user);
    }

    /**
     * Respond to a password change: sign out every session and "remember me"
     * device except this browser's, log it, dispatch PasswordChanged and tell
     * the user. Handles each change once, however many times it is reported
     * (e.g. the app fires PasswordReset and the middleware also notices).
     */
    public function passwordChanged(Authenticatable $user): void
    {
        $once = 'sentinel_password_changed_' . hash('sha256', get_class($user) . '|' . $user->getAuthIdentifier() . '|' . $this->passwordFingerprint($user));

        if (! Cache::add($once, true, now()->addHour())) {
            return;
        }

        $signOut = (bool) config('sentinel-log.sessions.end_on_password_change', true);

        if ($signOut) {
            $this->revokeOtherSessions($user);
        }

        if (AuditLog::enabled()) {
            AuthenticationLog::create([
                'authenticatable_id'   => $user->getAuthIdentifier(),
                'authenticatable_type' => get_class($user),
                'event_name'           => 'password_changed',
                'ip_address'           => $this->request->ip(),
                'user_agent'           => $this->request->userAgent(),
                'device_info'          => $this->fingerprintService->describe($this->request),
                'is_successful'        => true,
                'event_at'             => now(),
            ]);
        }

        SecurityEvents::dispatch(new PasswordChanged($user));

        if (config('sentinel-log.notifications.password_changed.enabled', true)) {
            try {
                Notification::send($user, new PasswordChangedAlert(
                    $this->request->ip(),
                    $this->fingerprintService->describe($this->request),
                    NotificationFormatter::time(now()),
                    $signOut,
                ));
            } catch (Throwable $e) {
                // A mail outage must not undo the sign-outs above.
                report($e);
            }
        }
    }

    private function guardName(?string $guard): string
    {
        return $guard ?? (string) config('auth.defaults.guard');
    }

    /**
     * Remove the sentinel session record on a normal logout.
     * Safe to call when session tracking is disabled — no-ops silently.
     */
    public function terminate(?string $sessionId): void
    {
        if (! $sessionId || ! config('sentinel-log.sessions.enabled', true)) {
            return;
        }

        SentinelSession::whereIn('session_id', $this->storedIds($sessionId))->delete();
    }

    /**
     * Forcefully end a tracked session, e.g. when the user clicks "deny this login".
     *
     * Deleting the record is not enough on its own: the attacker's browser
     * still holds a valid session cookie. The record is removed and a
     * revocation flag is set. The TrackSessionActivity middleware sees the
     * flag on that session's next request and logs it out. This works with
     * every session driver (file and cookie included), not only those whose
     * storage can be reached and deleted from here.
     */
    public function revoke(?string $trackingId): void
    {
        if (! $trackingId) {
            return;
        }

        // A raw session ID still works here, for links sent before 1.6.0.
        SentinelSession::whereIn('session_id', $this->storedIds($trackingId))->delete();

        $this->flagRevoked(SessionReference::trackingId($trackingId));
    }

    /**
     * The values a session may be stored under: its tracking ID, and the raw
     * ID for rows from before 1.6.0 that the migration hasn't converted.
     *
     * @return list<string>
     */
    private function storedIds(string $id): array
    {
        return array_values(array_unique([$id, SessionReference::trackingId($id)]));
    }

    public function isRevoked(string $trackingId): bool
    {
        return Cache::has($this->revocationKey(SessionReference::trackingId($trackingId)));
    }

    private function flagRevoked(string $trackingId): void
    {
        Cache::put(
            $this->revocationKey($trackingId),
            true,
            now()->addMinutes(max(1, (int) config('session.lifetime', 120)) + 1)
        );
    }

    /**
     * The user's signed-in sessions, the current one first, then the most
     * recently active. For an "active sessions" page. Each has `reference`,
     * `device` and `is_current` for display; the session ID stays hidden.
     *
     * @return Collection<int, SentinelSession>
     */
    public function activeSessions(Authenticatable $user): Collection
    {
        $mine = array_values($this->trackedLogins());

        return $this->queryFor($user)
            ->where('last_activity', '>=', $this->staleBefore())
            ->orderByDesc('last_activity')
            ->get()
            ->each(fn (SentinelSession $session) => $session
                ->markCurrent(in_array($session->session_id, $mine, true))
                ->append(['reference', 'device', 'is_current']))
            ->sortByDesc(fn (SentinelSession $session) => $session->is_current)
            ->values();
    }

    /**
     * Sign out one of the user's sessions, given its `reference` from
     * activeSessions(). It is logged out on its next request. Returns false
     * when the reference doesn't match any of this user's sessions.
     */
    public function revokeSession(Authenticatable $user, string $reference): bool
    {
        $session = $this->queryFor($user)
            ->pluck('session_id')
            ->first(fn (string $id) => hash_equals((string) SessionReference::for($id), $reference));

        if ($session === null) {
            return false;
        }

        $this->revoke($session);
        $this->endRememberedLogins($user);

        return true;
    }

    /**
     * Sign out every session of the user except the ones in this browser.
     * Returns how many were signed out. Also ends every "remember me" login,
     * including idle devices that no longer have a tracked session.
     */
    public function revokeOtherSessions(Authenticatable $user): int
    {
        $others = $this->queryFor($user)
            ->whereNotIn('session_id', array_values($this->trackedLogins()))
            ->pluck('session_id');

        $others->each(fn (string $id) => $this->revoke($id));
        $this->endRememberedLogins($user);

        return $others->count();
    }

    /**
     * Make every "remember me" cookie of the user stop working, by giving them
     * a new remember token, as Laravel's own logout does. Without this, a
     * device that was signed out deletes its session cookie and its
     * remember-me cookie signs it straight back in.
     *
     * Sessions that are open carry on, this browser's included, but no device
     * is remembered once its session ends. Does nothing for a user who has no
     * remember token, or whose model isn't an Eloquent model.
     */
    public function endRememberedLogins(Authenticatable $user): void
    {
        if ($user->getRememberTokenName() === '' || blank($user->getRememberToken()) || ! $user instanceof Model) {
            return;
        }

        $user->setRememberToken(Str::random(60));

        // Like EloquentUserProvider::updateRememberToken(): not a user edit.
        $timestamps       = $user->timestamps;
        $user->timestamps = false;
        $user->save();
        $user->timestamps = $timestamps;
    }

    /**
     * Refresh last_activity for a tracked session.
     * Returns false when the record no longer exists (revoked or pruned),
     * which the middleware treats as "this session is no longer valid".
     */
    public function touch(string $trackingId): bool
    {
        return SentinelSession::where('session_id', $trackingId)
            ->update(['last_activity' => now()]) > 0;
    }

    /**
     * Delete records whose session has been idle longer than the session
     * lifetime, so the table does not grow without bound. Wire into your scheduler:
     *
     *   $schedule->call(fn () => app(SessionTrackingService::class)->pruneStale())->daily();
     */
    public function pruneStale(): int
    {
        return SentinelSession::where('last_activity', '<', $this->staleBefore())->delete();
    }

    /**
     * Whether this request carries the session of a different device than the
     * one that logged in. Sessions tracked before binding existed (no stored
     * binding) are never treated as broken.
     */
    public function deviceBindingBroken(Request $request): bool
    {
        $session  = $request->session();
        $expected = $session->get(self::BINDING_KEY);

        if (! is_string($expected) || $expected === '') {
            return false;
        }

        $confirmed = (bool) $session->get(self::BINDING_CONFIRMED_KEY, false);
        $token     = $this->fingerprintService->tokenFrom($request);

        // The session cookie's settings changed since this login, and the browser
        // still has the device cookie from before. It is the same device.
        $earlier = $this->fingerprintService->defaultScopeTokenFrom($request);
        if ($token === null && $earlier !== null && hash_equals($expected, $this->bindingHash($earlier))) {
            return false;
        }

        // No token at all: suspicious only once the real browser has proven it
        // holds one. Before that the cookie may still be on its way.
        if ($token === null) {
            return $confirmed;
        }

        // A browser that sends a token always sent it with the login request
        // too, so a different token always means a different browser.
        if (! hash_equals($expected, $this->bindingHash($token))) {
            return true;
        }

        if (! $confirmed) {
            $session->put(self::BINDING_CONFIRMED_KEY, true);
        }

        return false;
    }

    /**
     * Record and alert on a suspected hijacking of a tracked session, at most
     * once per session so a replaying attacker cannot flood the user's inbox.
     * The alert describes the suspicious request, not the original login.
     */
    public function reportHijacking(Authenticatable $user, string $trackingId, Request $request, string $reason): void
    {
        $ttl = now()->addMinutes(max(1, (int) config('session.lifetime', 120)) + 1);

        if (! Cache::add('sentinel_session_hijack_reported_' . hash('sha256', $trackingId), true, $ttl)) {
            return;
        }

        $deviceInfo = $this->fingerprintService->describe($request);
        $location   = $this->geoService->getLocation((string) $request->ip());

        $log = AuthenticationLog::create([
            'authenticatable_id'   => $user->getKey(),
            'authenticatable_type' => get_class($user),
            'session_id'           => $trackingId,
            'event_name'           => 'hijacking_detected',
            'ip_address'           => $request->ip(),
            'user_agent'           => $request->userAgent(),
            'device_info'          => $deviceInfo,
            'location'             => $location,
            'is_successful'        => false,
            'event_at'             => now(),
        ]);

        SecurityEvents::dispatch(new SessionHijacked($user, $log, $reason));

        if (config('sentinel-log.notifications.session_hijacking.enabled', true)) {
            $suspicious = new SentinelSession([
                'session_id'    => $trackingId,
                'ip_address'    => $request->ip(),
                'user_agent'    => $request->userAgent(),
                'device_info'   => $deviceInfo,
                'location'      => $location,
                'last_activity' => now(),
            ]);

            Notification::send($user, new SessionHijackingDetected($suspicious, $reason));
        }
    }

    protected function bindingHash(string $token): string
    {
        return DeviceFingerprintService::hashToken($token);
    }

    /**
     * Sessions idle since before this moment are considered expired.
     */
    protected function staleBefore(): CarbonInterface
    {
        return now()->subMinutes(max(1, (int) config('session.lifetime', 120)));
    }

    /**
     * @return Builder<SentinelSession>
     */
    protected function queryFor(Authenticatable $authenticatable): Builder
    {
        return SentinelSession::where('authenticatable_id', $authenticatable->getKey())
            ->where('authenticatable_type', get_class($authenticatable));
    }

    protected function revocationKey(string $trackingId): string
    {
        return 'sentinel_session_revoked_' . hash('sha256', $trackingId);
    }

    /**
     * Compare a session with the user's other recent sessions and report a
     * mismatch in location or device.
     *
     * @deprecated 1.4.1 The package no longer calls this. It flagged every
     *             sign-in on a second device as hijacking. Stolen session
     *             cookies are caught by device binding (TrackSessionActivity),
     *             and new devices fire NewDeviceDetected. Will be removed in 2.0.
     *
     * @return array<string, mixed>|null
     */
    public function detectHijacking(SentinelSession $currentSession): ?array
    {
        // Use the session's own user: Auth::user() is the default guard's, which
        // is someone else (or nobody) when the login was on another guard.
        $activeSessions = SentinelSession::where('authenticatable_id', $currentSession->authenticatable_id)
            ->where('authenticatable_type', $currentSession->authenticatable_type)
            ->where('session_id', '!=', $currentSession->session_id)
            ->where('last_activity', '>=', now()->subMinutes(30))
            ->get();

        foreach ($activeSessions as $session) {
            $currentLocation = $currentSession->location ?? [];
            $otherLocation = $session->location ?? [];

            // Cast lat/lon to float before comparison — JSON deserialization can
            // produce int 0 vs float 0.0 for "unknown" coordinates, causing false positives.
            if (
                (float) ($currentLocation['lat'] ?? 0) !== (float) ($otherLocation['lat'] ?? 0) ||
                (float) ($currentLocation['lon'] ?? 0) !== (float) ($otherLocation['lon'] ?? 0) ||
                ($currentSession->device_info['hash'] ?? '') !== ($session->device_info['hash'] ?? '')
            ) {
                // Return the CURRENT (new) session as the suspicious one — it arrived
                // from a different location/device than the existing trusted sessions.
                // Returning the old session caused the notification email to describe
                // the trusted session as suspicious, which confused users.
                return [
                    'session' => $currentSession,
                    'reason'  => 'Location or device mismatch detected',
                ];
            }
        }

        return null;
    }
}
