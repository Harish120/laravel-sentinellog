<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Services;

use Harryes\SentinelLog\Support\AuditLog;
use Harryes\SentinelLog\Contracts\TwoFactorAuthenticatable;
use Harryes\SentinelLog\Events\DeviceTrusted;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\TrustedDevice;
use Harryes\SentinelLog\Support\NotificationFormatter;
use Harryes\SentinelLog\Support\SecurityEvents;
use Harryes\SentinelLog\Support\TwoFactorSecret;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Str;

/**
 * "Remember this device" for 2FA.
 *
 * After passing the 2FA challenge, a user can trust the browser they are on.
 * That browser gets a trust cookie of its own, and skips the challenge for
 * `two_factor.trusted_devices.days`.
 *
 * - The cookie is new every time a browser is trusted: a cookie the browser
 *   already had is never reused, so one planted by someone else (for example
 *   from a sibling subdomain) can't become trusted.
 * - Each user has their own cookie name, so users sharing a browser don't
 *   overwrite each other's trust.
 * - Trust records an HMAC of the user's 2FA secret and password hash. It ends
 *   by itself when either changes: 2FA set up again, or a password change or
 *   reset, whether or not the app revokes trust itself.
 * - It also ends when it expires, is revoked, or the user denies a login in a
 *   new-location email.
 *
 * Only a hash of the cookie is stored.
 */
class TrustedDeviceService
{
    private const COOKIE_PREFIX = 'sentinel_trusted_device_';
    private const TOKEN_LENGTH  = 64;

    public function __construct(
        private Request $request,
        private DeviceFingerprintService $fingerprints,
        private TwoFactorAuthenticationService $twoFactor,
    ) {}

    /**
     * Trust the browser making this request for the user. Only works in a
     * session that passed the 2FA challenge for this user; returns null
     * otherwise, or when the feature is turned off. Trusting a browser again
     * replaces its earlier trust.
     */
    public function trust(TwoFactorAuthenticatable&Authenticatable $user): ?TrustedDevice
    {
        $fingerprint = $this->credentialsFingerprint($user);

        if (! $this->enabled() || $fingerprint === null || ! $this->twoFactor->isVerified($user)) {
            return null;
        }

        // This browser's earlier trust (if any) is replaced, never reused.
        $previous = $this->tokenHashFrom($user, $this->request);
        if ($previous !== null) {
            $this->queryFor($user)->where('token_hash', $previous)->delete();
        }

        $token = Str::random(self::TOKEN_LENGTH);

        $device = TrustedDevice::create([
            'authenticatable_type'    => get_class($user),
            'authenticatable_id'      => $user->getAuthIdentifier(),
            'token_hash'              => hash('sha256', $token),
            'credentials_fingerprint' => $fingerprint,
            'name'                    => NotificationFormatter::device($this->fingerprints->describe($this->request)),
            'ip_address'              => $this->request->ip(),
            'expires_at'              => now()->addDays($this->days()),
        ]);

        $this->queueCookie($user, $token);
        $this->audit($user, 'device_trusted');
        SecurityEvents::dispatch(new DeviceTrusted($user, $device));

        return $device;
    }

    /**
     * Whether the browser that sent this request is trusted for the user.
     */
    public function isTrusted(TwoFactorAuthenticatable&Authenticatable $user, ?Request $request = null): bool
    {
        return $this->findTrusted($user, $request ?? $this->request) !== null;
    }

    /**
     * Pass the 2FA challenge for this session if the browser is trusted for
     * the user. Called by the 2FA middleware. Returns whether it passed.
     */
    public function passChallenge(TwoFactorAuthenticatable&Authenticatable $user, Request $request): bool
    {
        $device = $this->findTrusted($user, $request);

        if ($device === null) {
            return false;
        }

        $device->forceFill(['last_used_at' => now()])->save();
        $this->twoFactor->markVerified($user);
        $this->audit($user, '2fa_trusted_device');

        return true;
    }

    /**
     * The user's trusted devices, the current browser first, then the most
     * recently used. Each has `is_current` for display.
     *
     * @return Collection<int, TrustedDevice>
     */
    public function devices(Authenticatable $user): Collection
    {
        $current = $this->tokenHashFrom($user, $this->request);

        return $this->queryFor($user)
            ->where('expires_at', '>', now())
            ->orderByDesc('last_used_at')
            ->orderByDesc('created_at')
            ->get()
            ->each(fn (TrustedDevice $device) => $device
                ->markCurrent($current !== null && hash_equals($device->token_hash, $current))
                ->append('is_current'))
            ->sortByDesc(fn (TrustedDevice $device) => $device->is_current)
            ->values();
    }

    /**
     * Stop trusting one of the user's devices, by its `id` from devices().
     * Returns false when it isn't one of this user's devices.
     */
    public function revoke(Authenticatable $user, int|string $id): bool
    {
        return $this->queryFor($user)->whereKey($id)->delete() > 0;
    }

    /**
     * Stop trusting all of the user's devices. Returns how many were removed.
     */
    public function revokeAll(Authenticatable $user): int
    {
        return $this->queryFor($user)->delete();
    }

    /**
     * Delete expired trust records. Run by `sentinel-log:prune`.
     */
    public function pruneExpired(): int
    {
        return TrustedDevice::where('expires_at', '<=', now())->delete();
    }

    /**
     * The name of the user's trust cookie. Derived from the user with the app
     * key, so it doesn't reveal the user's ID.
     */
    public static function cookieName(Authenticatable $user): string
    {
        $identity = get_class($user) . '|' . $user->getAuthIdentifier();

        return self::COOKIE_PREFIX . substr(hash_hmac('sha256', $identity, (string) config('app.key')), 0, 16);
    }

    private function findTrusted(TwoFactorAuthenticatable&Authenticatable $user, Request $request): ?TrustedDevice
    {
        $fingerprint = $this->credentialsFingerprint($user);
        $tokenHash   = $this->tokenHashFrom($user, $request);

        if (! $this->enabled() || $fingerprint === null || $tokenHash === null) {
            return null;
        }

        $device = $this->queryFor($user)
            ->where('token_hash', $tokenHash)
            ->where('expires_at', '>', now())
            ->first();

        // Trust belongs to the credentials it was granted under: a new 2FA
        // secret or a new password ends it.
        if ($device === null || ! hash_equals($device->credentials_fingerprint, $fingerprint)) {
            return null;
        }

        return $device;
    }

    private function tokenHashFrom(Authenticatable $user, Request $request): ?string
    {
        $token = $request->cookie(self::cookieName($user));

        return is_string($token) && strlen($token) === self::TOKEN_LENGTH ? hash('sha256', $token) : null;
    }

    private function queueCookie(Authenticatable $user, string $token): void
    {
        [$domain, $path, $sameSite] = DeviceFingerprintService::cookieScope();

        Cookie::queue(Cookie::make(
            name: self::cookieName($user),
            value: $token,
            minutes: $this->days() * 24 * 60,
            path: $path,
            domain: $domain,
            secure: (bool) config('session.secure', false),
            httpOnly: true,
            raw: false,
            sameSite: $sameSite,
        ));
    }

    /**
     * Identifies the user's current 2FA secret and password without storing
     * anything that helps recover them: an HMAC keyed with the app key. Null
     * when the user has no 2FA secret, or one that can't be decrypted: no
     * device is trusted then.
     */
    private function credentialsFingerprint(TwoFactorAuthenticatable&Authenticatable $user): ?string
    {
        $secret = TwoFactorSecret::of($user);

        if (! is_string($secret) || $secret === '') {
            return null;
        }

        return hash_hmac('sha256', $secret . "\0" . $user->getAuthPassword(), (string) config('app.key'));
    }

    /**
     * @return Builder<TrustedDevice>
     */
    private function queryFor(Authenticatable $user): Builder
    {
        return TrustedDevice::query()
            ->where('authenticatable_type', get_class($user))
            ->where('authenticatable_id', $user->getAuthIdentifier());
    }

    private function enabled(): bool
    {
        return (bool) config('sentinel-log.two_factor.trusted_devices.enabled', true) && $this->days() > 0;
    }

    private function days(): int
    {
        return (int) config('sentinel-log.two_factor.trusted_devices.days', 30);
    }

    private function audit(Authenticatable $user, string $event): void
    {
        if (! AuditLog::enabled()) {
            return;
        }

        AuthenticationLog::create([
            'authenticatable_id'   => $user->getAuthIdentifier(),
            'authenticatable_type' => get_class($user),
            'session_id'           => app(SessionTrackingService::class)->currentTrackingId(),
            'event_name'           => $event,
            'ip_address'           => $this->request->ip(),
            'user_agent'           => DeviceFingerprintService::limit($this->request->userAgent()),
            'is_successful'        => true,
            'event_at'             => now(),
        ]);
    }
}
