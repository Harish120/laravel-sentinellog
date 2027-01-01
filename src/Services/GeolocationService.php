<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Services;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Looks up the location of an IP through an external provider (ipwho.is by default).
 *
 * The lookup runs synchronously on every login, failed login and logout,
 * so it must never become the bottleneck. An attacker can send failed
 * logins from many IPs to force uncached lookups. Without limits this ties
 * up PHP workers on a slow provider (Laravel's default HTTP timeout is 30
 * seconds) and burns through the provider's quota. Defences:
 *
 *  - short request and connect timeouts (`geo_timeout`, `geo_connect_timeout`);
 *  - no lookups for private or reserved addresses, which no provider can locate;
 *  - failed lookups are remembered per IP for `geo_failure_cache_seconds`;
 *  - a circuit breaker: after `geo_circuit_threshold` failures within a
 *    minute, the provider isn't called again for `geo_circuit_cooldown` seconds.
 *
 * When a lookup is skipped or fails, the country is reported as "Unknown".
 * See geo_fencing.block_unknown for how geo-fencing treats that.
 */
class GeolocationService
{
    private const FAILED_MARKER = ['sentinel_lookup_failed' => true];

    private const CIRCUIT_OPEN_KEY = 'sentinel_log_geo_circuit_open';

    private const CIRCUIT_FAILURES_KEY = 'sentinel_log_geo_failures';

    /**
     * Get geolocation data for an IP address.
     *
     * @return array<string, mixed>
     */
    public function getLocation(string $ip): array
    {
        if (in_array($ip, ['127.0.0.1', '::1'])) {
            $testIp = config('sentinel-log.geo_test_ip', null);
            if ($testIp) {
                $ip = $testIp;
            } else {
                return $this->local('Localhost');
            }
        }

        // Private (10/8, 192.168/16, fc00::/7 ...) and reserved ranges can't be
        // located. Sending them out wastes quota and leaks internal addressing.
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return $this->unknown($ip);
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return $this->local('Private network');
        }

        // An empty provider URL turns lookups off: no IP leaves the app.
        if (trim((string) config('sentinel-log.geo_provider_url', 'https://ipwho.is')) === '') {
            return $this->unknown($ip);
        }

        $cacheKey = "sentinel_log_geo_{$ip}";
        $data = Cache::get($cacheKey);

        if ($data === self::FAILED_MARKER) {
            return $this->unknown($ip);
        }

        if (! $this->isSuccessful($data)) {
            if (Cache::has(self::CIRCUIT_OPEN_KEY)) {
                return $this->unknown($ip);
            }

            $data = $this->fetch($ip);

            if ($this->isSuccessful($data)) {
                Cache::put($cacheKey, $data, now()->addHour());
            } else {
                // Remember the failure briefly, so repeated requests from this IP
                // don't each wait on the provider again.
                Cache::put($cacheKey, self::FAILED_MARKER, now()->addSeconds($this->failureCacheSeconds()));
                $this->recordProviderFailure();

                return $this->unknown($ip);
            }
        }

        /** @var array<string, mixed> $data */
        return [
            'country' => $data['country']   ?? 'Unknown',
            'city'    => $data['city']      ?? 'Unknown',
            'lat'     => $data['latitude']  ?? 0,
            'lon'     => $data['longitude'] ?? 0,
            'ip'      => $data['ip']        ?? $ip,
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    protected function fetch(string $ip): ?array
    {
        try {
            $baseUrl = rtrim((string) config('sentinel-log.geo_provider_url', 'https://ipwho.is'), '/');

            $response = Http::timeout(max(1, (int) config('sentinel-log.geo_timeout', 2)))
                ->connectTimeout(max(1, (int) config('sentinel-log.geo_connect_timeout', 1)))
                ->acceptJson()
                ->get("{$baseUrl}/" . rawurlencode($ip));

            $data = $response->successful() ? $response->json() : null;

            return is_array($data) ? $data : null;
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * Count a provider failure and open the circuit once there have been
     * too many within a minute.
     */
    protected function recordProviderFailure(): void
    {
        Cache::add(self::CIRCUIT_FAILURES_KEY, 0, now()->addMinute());
        $failures = (int) Cache::increment(self::CIRCUIT_FAILURES_KEY);

        if ($failures < max(1, (int) config('sentinel-log.geo_circuit_threshold', 5))) {
            return;
        }

        $cooldown = max(1, (int) config('sentinel-log.geo_circuit_cooldown', 60));

        // add() so only the request that trips the breaker logs the warning.
        if (Cache::add(self::CIRCUIT_OPEN_KEY, true, now()->addSeconds($cooldown))) {
            Cache::forget(self::CIRCUIT_FAILURES_KEY);

            Log::warning("SentinelLog: geolocation provider failed {$failures} times in a minute; skipping lookups for {$cooldown}s.");
        }
    }

    private function isSuccessful(mixed $data): bool
    {
        return is_array($data) && ($data['success'] ?? false) === true;
    }

    private function failureCacheSeconds(): int
    {
        return max(1, (int) config('sentinel-log.geo_failure_cache_seconds', 300));
    }

    /**
     * @return array<string, mixed>
     */
    private function local(string $city): array
    {
        return [
            'country' => 'Local',
            'city'    => $city,
            'lat'     => 0,
            'lon'     => 0,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function unknown(string $ip): array
    {
        return [
            'country' => 'Unknown',
            'city'    => 'Unknown',
            'lat'     => 0,
            'lon'     => 0,
            'ip'      => $ip,
        ];
    }
}
