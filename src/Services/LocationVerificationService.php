<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Services;

use Harryes\SentinelLog\Support\AuditLog;
use Harryes\SentinelLog\Events\LocationLoginDenied;
use Harryes\SentinelLog\Support\SecurityEvents;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\LocationVerification;
use Harryes\SentinelLog\Models\TrustedDevice;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

class LocationVerificationService
{
    public function __construct(private SessionTrackingService $sessionTrackingService) {}

    /**
     * Determine if the given location is new for this user.
     * "New" means the user has never successfully logged in from this city+country before.
     *
     * @param array<string, mixed> $location
     */
    public function isNewLocation(Authenticatable $user, array $location): bool
    {
        $city = $location['city'] ?? null;
        $country = $location['country'] ?? null;

        if (in_array($country, ['Local', 'Unknown'], true)) {
            return false;
        }

        $priorLogins = AuthenticationLog::where('authenticatable_id', $user->getKey())
            ->where('authenticatable_type', get_class($user))
            ->where('event_name', 'login')
            ->where('is_successful', true);

        // No login history at all — this is the user's first login, not a suspicious
        // location change. There is no baseline to compare against.
        if (! (clone $priorLogins)->exists()) {
            return false;
        }

        return ! (clone $priorLogins)
            ->where('location->city', $city)
            ->where('location->country', $country)
            ->exists();
    }

    /**
     * Create a new pending location verification record and return it.
     *
     * @param array<string, mixed> $location
     * @param array<string, mixed> $deviceInfo
     */
    public function create(
        Authenticatable $user,
        string $ip,
        array $location,
        array $deviceInfo,
        string $userAgent,
        ?string $sessionId
    ): LocationVerification {
        $ttlMinutes = config('sentinel-log.location_verification.token_ttl', 30);
        $token = Str::random(64);

        return LocationVerification::create([
            'authenticatable_type' => get_class($user),
            'authenticatable_id' => $user->getKey(),
            'token' => LocationVerification::hashToken($token),
            'session_id' => $sessionId,
            'ip_address' => $ip,
            'location' => $location,
            'user_agent' => $userAgent,
            'device_info' => $deviceInfo,
            'expires_at' => now()->addMinutes($ttlMinutes),
        ])->withPlainToken($token);
    }

    /**
     * Find a pending verification record by token without actioning it.
     * Used by the deny confirmation page to show location details before the user confirms.
     */
    public function findPending(string $token): ?LocationVerification
    {
        $record = $this->query($token)->first();

        return ($record && $record->isPending()) ? $record : null;
    }

    /**
     * Mark a verification token as verified.
     * Returns null if the token is invalid, expired, or already actioned.
     */
    public function verify(string $token): ?LocationVerification
    {
        return DB::transaction(function () use ($token) {
            $record = $this->query($token)->lockForUpdate()->first();

            if (! $record || ! $record->isPending()) {
                return null;
            }

            $record->update(['verified_at' => now()]);

            if (AuditLog::enabled()) {
                AuthenticationLog::create([
                    'authenticatable_id'   => $record->authenticatable_id,
                    'authenticatable_type' => $record->authenticatable_type,
                    'session_id'           => $record->session_id,
                    'event_name'           => 'location_verified',
                    'ip_address'           => $record->ip_address,
                    'user_agent'           => $record->user_agent,
                    'device_info'          => $record->device_info,
                    'location'             => $record->location,
                    'is_successful'        => true,
                    'event_at'             => now(),
                ]);
            }

            return $record;
        });
    }

    /**
     * Mark a verification token as denied and invalidate the associated session.
     * Returns null if the token is invalid, expired, or already actioned.
     */
    public function deny(string $token): ?LocationVerification
    {
        $record = DB::transaction(function () use ($token) {
            $record = $this->query($token)->lockForUpdate()->first();

            if (! $record || ! $record->isPending()) {
                return null;
            }

            $record->update(['denied_at' => now()]);

            if (AuditLog::enabled()) {
                AuthenticationLog::create([
                    'authenticatable_id'   => $record->authenticatable_id,
                    'authenticatable_type' => $record->authenticatable_type,
                    'session_id'           => $record->session_id,
                    'event_name'           => 'location_denied',
                    'ip_address'           => $record->ip_address,
                    'user_agent'           => $record->user_agent,
                    'device_info'          => $record->device_info,
                    'location'             => $record->location,
                    'is_successful'        => false,
                    'event_at'             => now(),
                ]);
            }

            // Remove the tracking record and flag the session as revoked. The
            // TrackSessionActivity middleware then logs that session out on its
            // next request, whatever the session driver. Deleting the session from
            // storage below is only a best-effort extra: it can't work for the file
            // or cookie drivers, or once the app has regenerated the session ID.
            $this->sessionTrackingService->revoke($record->session_id);

            $this->invalidateSession($record->session_id);

            // The user says this login wasn't them, so someone else has their
            // password and may have trusted a browser to skip 2FA. Remove all
            // of the user's trusted devices; they can trust theirs again after
            // passing 2FA.
            TrustedDevice::where('authenticatable_type', $record->authenticatable_type)
                ->where('authenticatable_id', $record->authenticatable_id)
                ->delete();

            // And a "remember me" cookie would sign that login straight back in.
            $user = $record->authenticatable;
            if ($user instanceof Authenticatable) {
                $this->sessionTrackingService->endRememberedLogins($user);
            }

            return $record;
        });

        // After the commit, so a failing listener can't undo the denial.
        if ($record !== null) {
            SecurityEvents::dispatch(new LocationLoginDenied($record));
        }

        return $record;
    }

    /**
     * Records are found by the hash of the token in the link.
     *
     * Links emailed before tokens were hashed hold the raw token, which is
     * also what those rows store, so a raw match is accepted too. That match
     * is skipped for anything shaped like a SHA-256 hash: otherwise a hash
     * read from a leaked table could be submitted as if it were a token.
     * A Str::random(64) token is never all lowercase hex in practice.
     *
     * @return Builder<LocationVerification>
     */
    private function query(string $token): Builder
    {
        $hashes = [LocationVerification::hashToken($token)];

        if (! preg_match('/\A[0-9a-f]{64}\z/', $token)) {
            $hashes[] = $token;
        }

        return LocationVerification::whereIn('token', $hashes);
    }

    /**
     * Delete expired verification records.
     */
    public function pruneExpired(): int
    {
        return LocationVerification::where('expires_at', '<', now())
            ->whereNull('verified_at')
            ->whereNull('denied_at')
            ->delete();
    }

    /**
     * Delete trusted or denied verification records older than the retention
     * period. They hold an IP, location and User-Agent and have no further use
     * once answered; pruneExpired() only covers unanswered ones.
     */
    public function pruneActionedOlderThan(?int $days = null): int
    {
        $days = $days ?? (int) config('sentinel-log.prune.days', 30);

        return LocationVerification::where('created_at', '<', now()->subDays($days))
            ->where(fn ($query) => $query->whereNotNull('verified_at')->orWhereNotNull('denied_at'))
            ->delete();
    }

    private function invalidateSession(?string $sessionId): void
    {
        if (! $sessionId) {
            return;
        }

        $driver = config('session.driver');

        // Database driver
        if ($driver === 'database') {
            try {
                DB::table(config('session.table', 'sessions'))
                    ->where('id', $sessionId)
                    ->delete();
            } catch (\Throwable) {
                // Table may not exist or driver may differ — silently skip
            }

            return;
        }

        // Cache-based drivers (redis, memcached, dynamodb, apc)
        // Laravel's CacheBasedSessionHandler stores sessions under the bare session ID
        // with no prefix. The correct store is identified by session.store, not session.connection
        // (that key is the database connection name used only by the database driver).
        if (in_array($driver, ['redis', 'memcached', 'dynamodb', 'apc'], true)) {
            try {
                $store = config('session.store') ?: $driver;
                Cache::store($store)->forget($sessionId);
            } catch (\Throwable) {
                // Driver or connection unavailable — silently skip
            }
        }

        // File-based sessions cannot be invalidated remotely without filesystem
        // access scoped to the session storage path. Customers using the file
        // driver should implement a session denylist in their own middleware.
    }
}
