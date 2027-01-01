<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Services;

use Harryes\SentinelLog\Contracts\TwoFactorAuthenticatable;
use Harryes\SentinelLog\Events\DeviceTrusted;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\TrustedDevice;
use Harryes\SentinelLog\Support\NotificationFormatter;
use Harryes\SentinelLog\Support\SecurityEvents;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;

/**
 * "Remember this device" for 2FA.
 *
 * After passing the 2FA challenge, a user can trust the browser they are on.
 * That browser then skips the challenge for `two_factor.trusted_devices.days`.
 * Trust is tied to the package's HttpOnly device cookie and to one user, and
 * it ends early when the user's 2FA secret changes (2FA turned off and on
 * again), when it is revoked, or when the user denies a login from that
 * browser in a location email.
 *
 * Anyone holding both the password and that browser's device cookie can sign
 * in without a code, as with any "remember this device" feature. Revoke a
 * user's trusted devices when their password changes.
 */
class TrustedDeviceService
{
    public function __construct(
        private Request $request,
        private DeviceFingerprintService $fingerprints,
        private TwoFactorAuthenticationService $twoFactor,
    ) {}

    /**
     * Trust the browser making this request for the user. Only works in a
     * session that passed the 2FA challenge for this user; returns null
     * otherwise, or when the feature is turned off. Trusting the same browser
     * again extends its trust.
     */
    public function trust(TwoFactorAuthenticatable&Authenticatable $user): ?TrustedDevice
    {
        $secret = $user->getTwoFactorSecret();

        if (! $this->enabled() || $secret === null || $secret === '' || ! $this->twoFactor->isVerified($user)) {
            return null;
        }

        $device = TrustedDevice::updateOrCreate(
            [
                'authenticatable_type' => get_class($user),
                'authenticatable_id'   => $user->getAuthIdentifier(),
                'token_hash'           => DeviceFingerprintService::hashToken($this->fingerprints->token()),
            ],
            [
                'secret_fingerprint' => $this->secretFingerprint($secret),
                'name'               => NotificationFormatter::device($this->fingerprints->describe($this->request)),
                'ip_address'         => $this->request->ip(),
                'expires_at'         => now()->addDays($this->days()),
            ]
        );

        $this->audit($user, 'device_trusted');
        SecurityEvents::dispatch(new DeviceTrusted($user, $device));

        return $device;
    }

    /**
     * Whether the browser that sent this request is trusted for the user.
     * Only the device cookie the browser actually sent counts.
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
        $current = $this->currentTokenHash($this->request);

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
     * Stop trusting all of the user's devices, for example after a password
     * change. Returns how many were removed.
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

    private function findTrusted(TwoFactorAuthenticatable&Authenticatable $user, Request $request): ?TrustedDevice
    {
        $secret = $user->getTwoFactorSecret();
        $token  = $this->currentTokenHash($request);

        if (! $this->enabled() || $token === null || $secret === null || $secret === '') {
            return null;
        }

        $device = $this->queryFor($user)
            ->where('token_hash', $token)
            ->where('expires_at', '>', now())
            ->first();

        // Trust belongs to the 2FA setup it was granted under: a new secret
        // means 2FA was set up again, and old trust must not carry over.
        if ($device === null || ! hash_equals($device->secret_fingerprint, $this->secretFingerprint($secret))) {
            return null;
        }

        return $device;
    }

    private function currentTokenHash(Request $request): ?string
    {
        $token = $this->fingerprints->tokenFrom($request);

        return $token === null ? null : DeviceFingerprintService::hashToken($token);
    }

    /**
     * Identifies the 2FA secret without storing anything that helps recover
     * it: an HMAC keyed with the app key.
     */
    private function secretFingerprint(string $secret): string
    {
        return hash_hmac('sha256', $secret, (string) config('app.key'));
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
        if (! config('sentinel-log.enabled', true)) {
            return;
        }

        AuthenticationLog::create([
            'authenticatable_id'   => $user->getAuthIdentifier(),
            'authenticatable_type' => get_class($user),
            'session_id'           => session()->getId(),
            'event_name'           => $event,
            'ip_address'           => $this->request->ip(),
            'user_agent'           => DeviceFingerprintService::limit($this->request->userAgent()),
            'is_successful'        => true,
            'event_at'             => now(),
        ]);
    }
}
