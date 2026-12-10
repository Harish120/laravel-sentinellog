<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Services;

use Carbon\CarbonInterface;
use Exception;
use Harryes\SentinelLog\Models\SentinelSession;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;

class SessionTrackingService
{
    /**
     * Session data key holding the ID this login was tracked under.
     *
     * Most auth scaffolding (Breeze, Fortify, Jetstream) calls
     * $request->session()->regenerate() right after Auth::attempt(), which is
     * after the Login event fired. The session ID at tracking time is stale
     * moments later, but session *data* survives regeneration. Storing the
     * tracking ID in the session lets logout, revocation and the activity
     * middleware always find the right record.
     */
    public const TRACKING_KEY = 'sentinel_log.tracking_id';

    /**
     * Session data key holding the guard the tracked user logged in through.
     */
    public const GUARD_KEY = 'sentinel_log.guard';

    /**
     * Session data key holding when last_activity was last written.
     */
    public const TOUCHED_KEY = 'sentinel_log.touched_at';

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
        $sessionId   = $session->getId();
        $previousId  = $session->get(self::TRACKING_KEY);
        $maxSessions = (int) config('sentinel-log.sessions.max_active', 5);
        $fingerprint = $this->fingerprintService->generate();
        $location    = $this->geoService->getLocation($this->request->ip());

        $record = DB::transaction(function () use ($authenticatable, $sessionId, $previousId, $maxSessions, $fingerprint, $location) {
            // Logging in again from the same browser replaces that browser's
            // earlier record instead of occupying a second slot.
            if (is_string($previousId) && $previousId !== $sessionId) {
                $this->queryFor($authenticatable)->where('session_id', $previousId)->delete();
            }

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

        $session->put(self::TRACKING_KEY, $sessionId);
        $session->put(self::GUARD_KEY, $guard);
        $session->put(self::TOUCHED_KEY, now()->getTimestamp());

        return $record;
    }

    /**
     * The ID the current session was tracked under, which stays stable even
     * after the framework regenerates the real session ID. Falls back to the
     * live session ID for sessions tracked before this key existed.
     */
    public function currentTrackingId(): ?string
    {
        if (! app()->bound('session')) {
            return null;
        }

        $trackingId = session()->get(self::TRACKING_KEY);

        return is_string($trackingId) && $trackingId !== '' ? $trackingId : session()->getId();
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

        SentinelSession::where('session_id', $sessionId)->delete();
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

        SentinelSession::where('session_id', $trackingId)->delete();

        Cache::put(
            $this->revocationKey($trackingId),
            true,
            now()->addMinutes(max(1, (int) config('session.lifetime', 120)) + 1)
        );
    }

    public function isRevoked(string $trackingId): bool
    {
        return Cache::has($this->revocationKey($trackingId));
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
     * Check for potential session hijacking.
     *
     * @return array<string, mixed>|null
     */
    public function detectHijacking(SentinelSession $currentSession): ?array
    {
        $user = Auth::user();
        if (! $user) {
            return null;
        }

        $activeSessions = SentinelSession::where('authenticatable_id', $user->getKey())
            ->where('authenticatable_type', get_class($user))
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
