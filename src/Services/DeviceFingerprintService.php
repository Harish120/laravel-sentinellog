<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Services;

use Harryes\SentinelLog\Models\AuthenticationLog;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Str;

class DeviceFingerprintService
{
    private const COOKIE_NAME = 'sentinel_device_token';
    private const COOKIE_LIFETIME = 60 * 24 * 365 * 2; // 2 years in minutes
    private const TOKEN_LENGTH = 64;

    /**
     * Request attribute holding a token minted during this request, so every
     * caller in the same request (session tracking, the login listener) sees
     * the same token instead of each queuing a different cookie.
     */
    private const MINTED_ATTRIBUTE = 'sentinel_log.minted_device_token';

    /**
     * Longest header value kept. Headers are attacker-controlled and stored on
     * every attempt, so a few kilobytes of User-Agent must not become a few
     * kilobytes per row.
     */
    public const MAX_HEADER_LENGTH = 512;

    protected Request $request;

    public function __construct(Request $request)
    {
        $this->request = $request;
    }

    /**
     * Generate a device fingerprint for the current request.
     *
     * The `token` field is the primary device identity signal: the SHA-256 hash
     * of a random value persisted in a long-lived HttpOnly cookie, stable across
     * IP and UA changes. Only the hash is returned because this array is stored
     * in the logs, and the raw value is what sessions are bound to: a leaked
     * table must not hand out working device cookies. Use token() for the raw value.
     * The `hash` field is a secondary header-based signal stored for forensic use.
     *
     * @return array<string, mixed>
     */
    public function generate(): array
    {
        return ['token' => self::hashToken($this->getOrCreateToken())] + $this->describe($this->request);
    }

    /**
     * The raw device token for this request, minting one if the browser has none.
     */
    public function token(): string
    {
        return $this->getOrCreateToken();
    }

    public static function hashToken(string $token): string
    {
        return hash('sha256', $token);
    }

    /**
     * Describe the device behind a request from its headers alone. Never mints
     * or queues a device cookie, so it is safe for requests that are being
     * rejected.
     *
     * @return array<string, mixed>
     */
    public function describe(Request $request): array
    {
        $userAgent = (string) self::limit($request->userAgent());

        return [
            'browser'         => $userAgent ?: null,
            'accept_language' => self::limit($request->header('accept-language')),
            'accept_encoding' => self::limit($request->header('accept-encoding')),
            'platform'        => $this->guessPlatform($userAgent),
            'hash'            => $this->createHash($request),
        ];
    }

    /**
     * Make an attacker-controlled header safe to store: valid UTF-8, no NUL
     * bytes, at most MAX_HEADER_LENGTH characters. Headers can hold any bytes,
     * and invalid UTF-8 makes JSON encoding (and some databases) throw, which
     * would abort the login listeners halfway through.
     */
    public static function limit(?string $value): ?string
    {
        if ($value === null) {
            return null;
        }

        $value = str_replace("\0", '', mb_scrub($value, 'UTF-8'));

        return mb_strlen($value, 'UTF-8') > self::MAX_HEADER_LENGTH ? mb_substr($value, 0, self::MAX_HEADER_LENGTH, 'UTF-8') : $value;
    }

    /**
     * The device token the browser actually sent with this request, or null.
     */
    public function tokenFrom(Request $request): ?string
    {
        $token = $request->cookie(self::cookieName());

        return self::isToken($token) ? $token : null;
    }

    /**
     * The device token from a cookie issued under the default scope, which may
     * no longer be the current one if the session cookie's settings changed.
     */
    public function defaultScopeTokenFrom(Request $request): ?string
    {
        $token = $request->cookie(self::COOKIE_NAME);

        return self::isToken($token) ? $token : null;
    }

    /**
     * Determine whether this device token has never been seen for this user.
     * Takes the raw token (token()); logs store its hash, and rows written
     * before tokens were hashed hold the raw value, so both are matched.
     * A new token means a genuinely new browser, device, or cleared cookies.
     * Returns false on the first-ever login — no baseline to compare against,
     * matching the same guard used in LocationVerificationService::isNewLocation().
     */
    public function isNewDevice(Authenticatable $user, string $token): bool
    {
        $priorLogins = AuthenticationLog::where('authenticatable_id', $user->getKey())
            ->where('authenticatable_type', get_class($user))
            ->where('is_successful', true);

        if (! (clone $priorLogins)->exists()) {
            return false;
        }

        return ! (clone $priorLogins)
            ->whereIn('device_info->token', [self::hashToken($token), $token])
            ->exists();
    }

    /**
     * Read the device token from the incoming cookie.
     * If absent, mint a cryptographically random token and queue it on the response
     * as a long-lived, HttpOnly cookie.
     */
    private function getOrCreateToken(): string
    {
        $existing = $this->tokenFrom($this->request)
            ?? $this->request->attributes->get(self::MINTED_ATTRIBUTE);

        if (is_string($existing)) {
            return $existing;
        }

        // A browser known under another scope keeps its identity, so changing
        // the session cookie's settings doesn't make every device look new.
        $token = $this->defaultScopeTokenFrom($this->request) ?? Str::random(self::TOKEN_LENGTH);
        $this->request->attributes->set(self::MINTED_ATTRIBUTE, $token);

        [$domain, $path, $sameSite] = self::cookieScope();

        Cookie::queue(
            Cookie::make(
                name: self::cookieName(),
                value: $token,
                minutes: self::COOKIE_LIFETIME,
                path: $path,
                domain: $domain,
                secure: (bool) config('session.secure', false),
                httpOnly: true,
                raw: false,
                sameSite: $sameSite,
            )
        );

        return $token;
    }

    /**
     * The device cookie is scoped like the session cookie: sessions are bound to
     * this token, so wherever the session cookie is sent, it must be sent too.
     * Trusted-device cookies use the same scope.
     *
     * @return array{?string, string, string} domain, path, SameSite
     */
    public static function cookieScope(): array
    {
        $domain = config('session.domain');
        $path   = config('session.path');

        return [
            is_string($domain) && $domain !== '' ? $domain : null,
            is_string($path) && $path !== '' ? $path : '/',
            strtolower((string) config('session.same_site')) === 'none' ? 'none' : 'lax',
        ];
    }

    /**
     * The cookie's name includes its scope unless that is the default one.
     * Browsers keep same-named cookies with different scopes side by side and
     * send both, so a cookie left over from a narrower scope would otherwise
     * shadow the right one and make a genuine session look hijacked.
     */
    public static function cookieName(): string
    {
        $scope = self::cookieScope();

        return $scope === [null, '/', 'lax']
            ? self::COOKIE_NAME
            : self::COOKIE_NAME . '_' . substr(hash('sha256', implode('|', $scope)), 0, 8);
    }

    /**
     * @phpstan-assert-if-true string $value
     */
    private static function isToken(mixed $value): bool
    {
        return is_string($value) && strlen($value) === self::TOKEN_LENGTH;
    }

    /**
     * Guess the platform from the user agent string.
     */
    protected function guessPlatform(string $userAgent): ?string
    {
        return match (true) {
            stripos($userAgent, 'Android') !== false                                         => 'Android',
            stripos($userAgent, 'iPhone') !== false || stripos($userAgent, 'iPad') !== false => 'iOS',
            stripos($userAgent, 'Windows') !== false                                         => 'Windows',
            stripos($userAgent, 'Mac') !== false                                             => 'MacOS',
            stripos($userAgent, 'Linux') !== false                                           => 'Linux',
            default                                                                          => null,
        };
    }

    /**
     * Build a secondary header-based fingerprint hash.
     * IP address is intentionally excluded — it is network state, not device identity,
     * and changes constantly for mobile users and dynamic-IP connections.
     */
    protected function createHash(Request $request): string
    {
        $data = array_filter([
            $request->userAgent(),
            $request->header('accept-language'),
            $request->header('accept-encoding'),
        ]);

        return hash('sha256', implode('|', $data));
    }
}
