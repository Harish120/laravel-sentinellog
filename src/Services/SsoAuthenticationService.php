<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Services;

use Harryes\SentinelLog\Models\SsoToken;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\StatefulGuard;
use Illuminate\Support\Str;
use LogicException;

/**
 * One-time, short-lived login tokens for single sign-on between apps.
 *
 *  - Only a SHA-256 hash of each token is stored, so a database leak does
 *    not hand out working login tokens.
 *  - A token is consumed by deleting its row and checking that exactly one
 *    row was deleted. Of two concurrent requests with the same token, only
 *    one can succeed.
 *  - Tokens expire after `sso.token_ttl_minutes` (default 5).
 */
class SsoAuthenticationService
{
    /**
     * Request attribute recording which user was just authenticated by an
     * SSO token, so the Login listener can tell SSO logins from others
     * without reading (and consuming) request input itself.
     */
    public const REQUEST_ATTRIBUTE = 'sentinel_log.sso_user';

    public function generateToken(Authenticatable $authenticatable, string $clientId): string
    {
        $token = Str::random(64);

        SsoToken::create([
            'authenticatable_id'   => $authenticatable->getAuthIdentifier(),
            'authenticatable_type' => get_class($authenticatable),
            'token'                => $this->hashToken($token),
            'client_id'            => $clientId,
            'issued_at'            => now(),
            'expires_at'           => now()->addMinutes($this->ttlMinutes()),
        ]);

        return $token;
    }

    /**
     * Validate and consume a token. Returns the user it was issued for, or
     * null if the token is unknown, expired, issued for another client,
     * already used, or belongs to a user that no longer exists.
     */
    public function validateToken(string $token, string $clientId): ?object
    {
        $ssoToken = SsoToken::where('token', $this->hashToken($token))
            ->where('client_id', $clientId)
            ->first();

        if (! $ssoToken || ! $ssoToken->isValid()) {
            return null;
        }

        $user = $ssoToken->authenticatable;

        // Verify the related user still exists before consuming the token.
        // A deleted user account would return null here; deleting the token
        // first would burn it silently with no audit trail.
        if ($user === null) {
            return null;
        }

        // One-time use, enforced by the database: only the request whose
        // DELETE actually removes the row may use the token. A separate
        // find-then-delete would let concurrent requests both succeed.
        if (SsoToken::whereKey($ssoToken->getKey())->delete() !== 1) {
            return null;
        }

        if ($user instanceof Authenticatable) {
            request()->attributes->set(self::REQUEST_ATTRIBUTE, $this->identity($user));
        }

        return $user;
    }

    /**
     * Validate a token and log its user in. This is the recommended entry
     * point for an SSO callback route. Read the token from the POST body, not
     * the query string, so it doesn't end up in logs, browser history or
     * Referer headers.
     */
    public function login(string $token, string $clientId, ?string $guard = null, bool $remember = false): ?Authenticatable
    {
        // Token guards (e.g. Sanctum) can't hold a login session.
        $authGuard = app(AuthFactory::class)->guard($guard);

        if (! $authGuard instanceof StatefulGuard) {
            throw new LogicException('SentinelLog: SSO login needs a stateful (session) guard.');
        }

        $user = $this->validateToken($token, $clientId);

        if (! $user instanceof Authenticatable) {
            return null;
        }

        $authGuard->login($user, $remember);

        return $user;
    }

    /**
     * Whether this user was authenticated by an SSO token during the
     * current request.
     */
    public function wasAuthenticatedViaSso(Authenticatable $user): bool
    {
        return request()->attributes->get(self::REQUEST_ATTRIBUTE) === $this->identity($user);
    }

    /**
     * Delete expired tokens. Wire into your scheduler:
     *
     *   $schedule->call(fn () => app(SsoAuthenticationService::class)->pruneExpired())->daily();
     */
    public function pruneExpired(): int
    {
        return SsoToken::where('expires_at', '<', now())->delete();
    }

    protected function hashToken(string $token): string
    {
        return hash('sha256', $token);
    }

    /**
     * Token lifetime in minutes. `token_ttl_minutes` is the current setting.
     * A published config from an earlier version may still set
     * `token_lifetime` in hours, which is honoured so an upgrade doesn't
     * silently change behaviour.
     */
    protected function ttlMinutes(): int
    {
        $minutes = config('sentinel-log.sso.token_ttl_minutes');

        if ($minutes === null && config('sentinel-log.sso.token_lifetime') !== null) {
            $minutes = (int) config('sentinel-log.sso.token_lifetime') * 60;
        }

        return max(1, (int) ($minutes ?? 5));
    }

    private function identity(Authenticatable $user): string
    {
        return get_class($user) . '|' . $user->getAuthIdentifier();
    }
}
