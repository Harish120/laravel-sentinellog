<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Services;

use Harryes\SentinelLog\Support\AuditLog;
use Harryes\SentinelLog\Events\AccountThrottled;
use Harryes\SentinelLog\Events\GeoFenceBlocked;
use Harryes\SentinelLog\Events\IpBlocked;
use Harryes\SentinelLog\Support\SecurityEvents;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\BlockedIp;
use Harryes\SentinelLog\Support\AttemptCounter;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Symfony\Component\HttpFoundation\IpUtils;

/**
 * Three layers of protection against password guessing:
 *
 *  1. Per account + IP throttle (`threshold` failures per `window` minutes).
 *     Exceeding it returns 429 for that account from that IP only. Other users
 *     behind the same NAT, office or mobile carrier are not affected, so an
 *     attacker cannot lock everyone out by submitting junk credentials.
 *
 *  2. IP-wide block (`ip_threshold` failures across any accounts). Catches
 *     password spraying. Creates a BlockedIp record for `block_minutes`,
 *     doubling each time the same IP is blocked again, up to `block_duration`
 *     hours. A shared IP caught up in one burst is let back in soon.
 *
 *  3. Per-account limit across all IPs (`account_threshold` failures per
 *     `window` minutes). Catches guessing spread over many IPs, which never
 *     trips the first two. The account is then refused for a minute, and every
 *     further failure refuses it for twice as long, up to
 *     `account_lock_minutes`. Browsers that have signed in to the account
 *     before are exempt, so an attacker can't lock the owner out.
 *
 * IPv6 addresses are grouped by `ipv6_prefix` (default /64) because a single
 * subscriber is usually handed an entire /64 and could otherwise rotate
 * through billions of addresses. IPs in `allowlist` are never IP-blocked,
 * but the per-account throttle still applies to them.
 */
class BruteForceProtectionService
{
    protected Request $request;

    protected GeolocationService $geoService;

    /**
     * Answers from isIpBlocked() in this request, by IP. A failed login asks
     * twice (before logging it and before counting it).
     *
     * @var array<string, bool>
     */
    private array $blockedIps = [];

    public function __construct(Request $request, GeolocationService $geoService)
    {
        $this->request = $request;
        $this->geoService = $geoService;
    }

    /**
     * Check if the IP (or the IPv6 network it belongs to) is blocked.
     */
    public function isIpBlocked(string $ip): bool
    {
        if (! config('sentinel-log.brute_force.enabled', true) || $this->isAllowlisted($ip)) {
            return false;
        }

        // The bare IP is checked as well so block records created before IPv6
        // grouping was introduced keep working.
        return $this->blockedIps[$ip] ??= BlockedIp::whereIn('ip_address', array_unique([$ip, $this->networkKey($ip)]))
            ->get()
            ->contains(fn (BlockedIp $record) => $record->isActive());
    }

    /**
     * Get the current IP-wide failed attempt count for an IP.
     */
    public function getAttempts(string $ip): int
    {
        if (! config('sentinel-log.brute_force.enabled', true)) {
            return 0;
        }

        return (int) Cache::get($this->ipCacheKey($ip), 0);
    }

    /**
     * Get the current failed attempt count for an account from an IP.
     */
    public function getAccountAttempts(string $accountKey, string $ip): int
    {
        if (! config('sentinel-log.brute_force.enabled', true)) {
            return 0;
        }

        return (int) Cache::get($this->accountCacheKey($accountKey, $ip), 0);
    }

    /**
     * Record a failed attempt and enforce both protection layers.
     *
     * Pass the key from accountKey() so the attempt is also counted against the
     * targeted account. Without it only the IP-wide counter is used. Pass the
     * user too, if known, so AccountThrottled can say whose account it was.
     */
    public function checkBruteForce(?string $accountKey = null, ?Authenticatable $user = null): void
    {
        if (! config('sentinel-log.brute_force.enabled', true)) {
            return;
        }

        $ip = (string) $this->request->ip();

        if ($this->isIpBlocked($ip)) {
            abort(403, 'Your IP has been blocked due to suspicious activity.');
        }

        // Count every layer before deciding, so an already-throttled account
        // still contributes to the IP-wide spray counter.
        $accountAttempts = $accountKey !== null ? $this->hit($this->accountCacheKey($accountKey, $ip)) : 0;
        $allIpAttempts = $accountKey !== null ? $this->hit($this->allIpsCacheKey($accountKey)) : 0;
        $ipAttempts = $this->isAllowlisted($ip) ? 0 : $this->hit($this->ipCacheKey($ip));

        if ($ipAttempts >= $this->ipThreshold()) {
            // updateOrCreate handles the case where an expired block record already
            // exists for this IP — create() would throw a unique constraint violation.
            $block = BlockedIp::updateOrCreate(
                ['ip_address' => $this->networkKey($ip)],
                [
                    'blocked_at' => now(),
                    'expires_at' => now()->addMinutes($this->nextBlockMinutes($ip)),
                    'reason'     => 'Excessive failed login attempts',
                ]
            );
            Cache::forget($this->ipCacheKey($ip));
            $this->blockedIps = [];
            SecurityEvents::dispatch(new IpBlocked($this->networkKey($ip), $block));
            abort(403, 'Too many login attempts. Your IP is now blocked.');
        }

        if ($accountKey !== null) {
            $this->enforceAccountLimit($accountKey, $user, $ip, $allIpAttempts);
        }

        if ($accountKey !== null && $accountAttempts >= $this->accountThreshold()) {
            // Only the attempt that reaches the limit, so a flood fires it once.
            if ($accountAttempts === $this->accountThreshold()) {
                SecurityEvents::dispatch(new AccountThrottled($user, $ip, $accountAttempts));
            }

            abort(429, 'Too many login attempts. Please try again later.');
        }
    }

    /**
     * Layer 3. The device lookup only runs once the account is under attack.
     */
    private function enforceAccountLimit(string $accountKey, ?Authenticatable $user, string $ip, int $allIpAttempts): void
    {
        $locked = $this->accountLockSeconds($accountKey) > 0;
        $lockNow = ! $locked && ($allIpAttempts >= $this->allIpsThreshold() || $this->accountLocks($accountKey) > 0);

        if ((! $locked && ! $lockNow) || $this->isKnownDevice($user)) {
            return;
        }

        // While locked, a wrong password gets the same answer as a right one
        // would, so a locked account can't be used to test passwords.
        if ($lockNow && $this->lockAccount($accountKey) === 1) {
            SecurityEvents::dispatch(new AccountThrottled($user, $ip, $allIpAttempts, acrossIps: true));
        }

        abort(429, 'Too many login attempts. Please try again later.');
    }

    /**
     * Whether this account is currently throttled for the given IP.
     * Checked on successful login too, otherwise a throttled attacker would
     * still be let in the moment they guessed the right password.
     */
    public function isAccountLocked(Authenticatable $user, string $ip): bool
    {
        if (! config('sentinel-log.brute_force.enabled', true)) {
            return false;
        }

        $accountKey = (string) $this->accountKey($user);

        return $this->getAccountAttempts($accountKey, $ip) >= $this->accountThreshold()
            || ($this->accountLockSeconds($accountKey) > 0 && ! $this->isKnownDevice($user));
    }

    /**
     * How many seconds this account is still refused for, from browsers that
     * have not signed in to it before. 0 when it isn't locked.
     */
    public function accountLockSeconds(string $accountKey): int
    {
        if (! config('sentinel-log.brute_force.enabled', true)) {
            return 0;
        }

        $until = (int) Cache::get($this->lockCacheKey($accountKey), 0);

        return max(0, $until - now()->getTimestamp());
    }

    /**
     * Whether this browser has signed in to the user's account before, going
     * by its device cookie. The cookie is random and HttpOnly, so an attacker
     * can't present the owner's.
     */
    public function isKnownDevice(?Authenticatable $user): bool
    {
        if ($user === null) {
            return false;
        }

        $token = app(DeviceFingerprintService::class)->tokenFrom($this->request);

        if ($token === null) {
            return false;
        }

        return AuthenticationLog::where('authenticatable_id', $user->getAuthIdentifier())
            ->where('authenticatable_type', get_class($user))
            ->where('is_successful', true)
            ->whereIn('device_info->token', [DeviceFingerprintService::hashToken($token), $token])
            ->exists();
    }

    /**
     * Whether a failed attempt from this IP against this account will be
     * refused anyway: the IP (or its IPv6 network) is blocked, or the account
     * is throttled for it. Such attempts are not logged again. They have
     * already been recorded up to the threshold, and logging every one would
     * let an attacker grow the table as fast as they can send requests.
     */
    public function isThrottled(?string $accountKey, string $ip, ?Authenticatable $user = null): bool
    {
        if (! config('sentinel-log.brute_force.enabled', true)) {
            return false;
        }

        if ($this->isIpBlocked($ip)) {
            return true;
        }

        if ($accountKey === null) {
            return false;
        }

        return $this->getAccountAttempts($accountKey, $ip) >= $this->accountThreshold()
            || ($this->accountLockSeconds($accountKey) > 0 && ! $this->isKnownDevice($user));
    }

    /**
     * Build the key that identifies the targeted account.
     *
     * When the user exists the key is based on their identity, so the Failed
     * and Login events resolve to the same key. For unknown users it falls
     * back to a hash of the submitted credentials with any password field removed.
     *
     * @param array<string, mixed> $credentials
     */
    public function accountKey(?Authenticatable $user, array $credentials = []): ?string
    {
        if ($user !== null) {
            return 'user:' . get_class($user) . '|' . $user->getAuthIdentifier();
        }

        $identifiers = [];

        foreach ($credentials as $key => $value) {
            if (str_contains(strtolower((string) $key), 'password') || ! is_scalar($value)) {
                continue;
            }

            $identifiers[(string) $key] = mb_strtolower(trim((string) $value));
        }

        if ($identifiers === []) {
            return null;
        }

        ksort($identifiers);

        return 'credentials:' . hash('sha256', (string) json_encode($identifiers));
    }

    /**
     * Check geo-fencing rules.
     * Pass the authenticated user when available so the audit log entry
     * can be correlated to a specific account.
     *
     * Every refusal aborts, but the same visitor and account are logged once per
     * `window`. This also runs as route middleware, where anyone can trigger it
     * on every request, so logging each one would let them fill the table.
     */
    public function checkGeoFence(?Authenticatable $user = null): void
    {
        if (! config('sentinel-log.geo_fencing.enabled', false)) {
            return;
        }

        $allowedCountries = config('sentinel-log.geo_fencing.allowed_countries', []);
        if (empty($allowedCountries)) {
            return;
        }

        $location = $this->geoService->getLocation($this->request->ip());
        $country  = $location['country'] ?? null;

        // "Unknown" means the lookup failed or was skipped (provider down, rate
        // limited, circuit open). Blocking is the safe default, but it means an
        // outage, or an attacker exhausting the provider's quota, blocks every
        // login. block_unknown = false lets those logins through instead.
        if ($country === 'Unknown' && ! config('sentinel-log.geo_fencing.block_unknown', true)) {
            return;
        }

        if ($country && ! in_array($country, $allowedCountries, true)) {
            if ($this->shouldLogGeoFenceBlock($user)) {
                if (AuditLog::enabled()) {
                    AuthenticationLog::create([
                        'authenticatable_id'   => $user?->getKey(),
                        'authenticatable_type' => $user !== null ? get_class($user) : null,
                        'event_name'           => 'geo_fence_blocked',
                        'ip_address'           => $this->request->ip(),
                        'user_agent'           => $this->request->userAgent(),
                        'location'             => $location,
                        'is_successful'        => false,
                        'event_at'             => now(),
                    ]);
                }

                SecurityEvents::dispatch(new GeoFenceBlocked($user, (string) $this->request->ip(), $location));
            }

            abort(403, 'Login not allowed from your location.');
        }
    }

    private function shouldLogGeoFenceBlock(?Authenticatable $user): bool
    {
        $visitor = $this->networkKey((string) $this->request->ip()) . '|' . $this->accountKey($user);

        return Cache::add(
            'sentinel_geo_fence_logged_' . hash('sha256', $visitor),
            true,
            now()->addMinutes(max(1, (int) config('sentinel-log.brute_force.window', 15)))
        );
    }

    /**
     * Reset the failed-attempt counter for one account from one IP after it
     * logs in successfully.
     *
     * The IP-wide counter is intentionally left alone. Otherwise an attacker
     * who owns a single valid account could log into it between spray attempts
     * to keep resetting the counter.
     */
    public function clearAccountAttempts(Authenticatable $user, string $ip): void
    {
        Cache::forget($this->accountCacheKey((string) $this->accountKey($user), $ip));
    }

    /**
     * Reset the IP-wide failed-attempt counter. Intended for manual or admin
     * use. The package no longer calls this on login (see clearAccountAttempts).
     * The BlockedIp record is left intact and expires on its own schedule.
     */
    public function clearAttempts(string $ip): void
    {
        Cache::forget($this->ipCacheKey($ip));
    }

    /**
     * Delete expired block records.
     * Wire this into your scheduler to keep the sentinel_blocked_ips table clean:
     *
     *   $schedule->call(fn () => app(BruteForceProtectionService::class)->pruneExpired())->daily();
     */
    public function pruneExpired(): int
    {
        return BlockedIp::whereNotNull('expires_at')
            ->where('expires_at', '<', now())
            ->delete();
    }

    /**
     * Normalise an IP into the unit that is counted and blocked.
     * IPv4 addresses are returned unchanged. IPv6 addresses are masked to the
     * configured prefix, e.g. 2001:db8:1:2:aaaa::1 → 2001:db8:1:2::/64.
     */
    public function networkKey(string $ip): string
    {
        $binary = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? @inet_pton($ip) : false;

        if ($binary === false || strlen($binary) !== 16) {
            return $ip;
        }

        // IPv4-mapped addresses (::ffff:1.2.3.4) are really IPv4 and must not
        // be grouped, or every mapped client would share one counter.
        if (str_starts_with($binary, str_repeat("\0", 10) . "\xff\xff")) {
            return (string) inet_ntop(substr($binary, 12));
        }

        $prefix = max(1, min(128, (int) config('sentinel-log.brute_force.ipv6_prefix', 64)));

        if ($prefix === 128) {
            return (string) inet_ntop($binary);
        }

        $fullBytes = intdiv($prefix, 8);
        $masked = substr($binary, 0, $fullBytes);

        if ($prefix % 8 !== 0) {
            $masked .= chr(ord($binary[$fullBytes]) & (0xFF << (8 - $prefix % 8)) & 0xFF);
        }

        return inet_ntop(str_pad($masked, 16, "\0")) . '/' . $prefix;
    }

    protected function isAllowlisted(string $ip): bool
    {
        $allowlist = array_values(array_filter((array) config('sentinel-log.brute_force.allowlist', [])));

        return $allowlist !== [] && IpUtils::checkIp($ip, $allowlist);
    }

    /**
     * Atomically increment a counter, starting a fixed window on first use.
     * It is atomic on the cache stores that support it (redis, memcached,
     * database), so parallel requests cannot all read the same stale count.
     */
    protected function hit(string $key): int
    {
        return AttemptCounter::hit($key, max(1, (int) config('sentinel-log.brute_force.window', 15)) * 60);
    }

    /**
     * How long to block this IP now: `block_minutes` the first time, doubling
     * with every block since it last stayed clean for `block_duration` hours.
     */
    protected function nextBlockMinutes(string $ip): int
    {
        $key = 'sentinel_brute_force_blocks_' . $this->networkKey($ip);
        $first = max(1, (int) config('sentinel-log.brute_force.block_minutes', 15));
        $cap = max(1, (int) config('sentinel-log.brute_force.block_duration', 24)) * 60;

        $blocks = (int) Cache::get($key, 0) + 1;
        $minutes = (int) min($cap, $first * 2 ** min($blocks - 1, 20));

        Cache::put($key, $blocks, now()->addMinutes($minutes + $cap));

        return max(1, min($cap, $minutes));
    }

    /**
     * Lock the account for the next step (1 minute, then doubling up to
     * `account_lock_minutes`) and return which lock in the series this is.
     */
    protected function lockAccount(string $accountKey): int
    {
        $locks = $this->accountLocks($accountKey) + 1;
        $cap = max(1, (int) config('sentinel-log.brute_force.account_lock_minutes', 15)) * 60;
        $seconds = (int) min($cap, 60 * 2 ** min($locks - 1, 20));

        Cache::put($this->lockCacheKey($accountKey), now()->getTimestamp() + $seconds, $seconds);
        // Forgotten after a day without a new lock, so the series starts over.
        Cache::put($this->locksCacheKey($accountKey), $locks, now()->addDay());

        return $locks;
    }

    protected function accountLocks(string $accountKey): int
    {
        return (int) Cache::get($this->locksCacheKey($accountKey), 0);
    }

    protected function allIpsThreshold(): int
    {
        return max(1, (int) config('sentinel-log.brute_force.account_threshold', 20));
    }

    protected function allIpsCacheKey(string $accountKey): string
    {
        return 'sentinel_brute_force_acct_all_' . hash('sha256', $accountKey);
    }

    protected function lockCacheKey(string $accountKey): string
    {
        return 'sentinel_brute_force_acct_lock_' . hash('sha256', $accountKey);
    }

    protected function locksCacheKey(string $accountKey): string
    {
        return 'sentinel_brute_force_acct_locks_' . hash('sha256', $accountKey);
    }

    protected function accountThreshold(): int
    {
        return max(1, (int) config('sentinel-log.brute_force.threshold', 5));
    }

    protected function ipThreshold(): int
    {
        return max(1, (int) config('sentinel-log.brute_force.ip_threshold', 50));
    }

    protected function ipCacheKey(string $ip): string
    {
        return 'sentinel_brute_force_' . $this->networkKey($ip);
    }

    protected function accountCacheKey(string $accountKey, string $ip): string
    {
        return 'sentinel_brute_force_acct_' . hash('sha256', $accountKey . '|' . $this->networkKey($ip));
    }
}
