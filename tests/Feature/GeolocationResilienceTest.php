<?php

declare(strict_types=1);

use Harryes\SentinelLog\Services\BruteForceProtectionService;
use Harryes\SentinelLog\Services\GeolocationService;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Support\Facades\Http;
use Symfony\Component\HttpKernel\Exception\HttpException;

beforeEach(function () {
    config([
        'sentinel-log.geo_provider_url'          => 'https://geo.test',
        'sentinel-log.geo_timeout'               => 2,
        'sentinel-log.geo_connect_timeout'       => 1,
        'sentinel-log.geo_failure_cache_seconds' => 300,
        'sentinel-log.geo_circuit_threshold'     => 5,
        'sentinel-log.geo_circuit_cooldown'      => 60,
    ]);
});

function geo(): GeolocationService
{
    return app(GeolocationService::class);
}

/**
 * Fake a provider that is down (connection errors) until $state['up'] is set,
 * counting every call that actually reaches it. Laravel does not record
 * requests whose fake throws, so assertSentCount() can't be used here.
 *
 * @param array{calls: int, up: bool} $state
 */
function fakeFlakyProvider(array &$state): void
{
    Http::fake(function () use (&$state) {
        $state['calls']++;

        if (! $state['up']) {
            throw new ConnectionException('provider down');
        }

        return Http::response(providerOk('Germany', 'Berlin'));
    });
}

/**
 * @return array<string, mixed>
 */
function providerOk(string $country = 'France', string $city = 'Paris'): array
{
    return ['success' => true, 'country' => $country, 'city' => $city, 'latitude' => 48.8, 'longitude' => 2.3];
}

it('calls the provider with short timeouts instead of the 30 second default', function () {
    $seen = [];
    Http::fake(function ($request, array $options) use (&$seen) {
        $seen = $options;

        return Http::response(providerOk());
    });

    expect(geo()->getLocation('203.0.113.10')['country'])->toBe('France')
        ->and($seen['timeout'] ?? null)->toBe(2)
        ->and($seen['connect_timeout'] ?? null)->toBe(1);
});

it('never sends private or reserved addresses to the provider', function (string $ip) {
    Http::fake();

    expect(geo()->getLocation($ip))->toMatchArray(['country' => 'Local', 'city' => 'Private network']);
    Http::assertNothingSent();
})->with(['10.1.2.3', '192.168.1.20', '172.16.0.5', 'fd00::1', '169.254.1.1']);

it('remembers a failed lookup so the same IP does not hit the provider again', function () {
    $state = ['calls' => 0, 'up' => false];
    fakeFlakyProvider($state);

    expect(geo()->getLocation('203.0.113.20')['country'])->toBe('Unknown')
        ->and(geo()->getLocation('203.0.113.20')['country'])->toBe('Unknown')
        ->and($state['calls'])->toBe(1);
});

it('retries a failed IP once the failure cache expires', function () {
    Http::fakeSequence()->pushStatus(503)->push(providerOk());

    expect(geo()->getLocation('203.0.113.21')['country'])->toBe('Unknown');

    $this->travel(301)->seconds();

    expect(geo()->getLocation('203.0.113.21')['country'])->toBe('France');
});

it('treats an HTTP error response as a failure even if it contains JSON', function () {
    Http::fake(['*' => Http::response(providerOk(), 429)]);

    expect(geo()->getLocation('203.0.113.22')['country'])->toBe('Unknown');
});

it('stops calling a failing provider once the circuit breaker trips', function () {
    $state = ['calls' => 0, 'up' => false];
    fakeFlakyProvider($state);

    foreach (range(1, 5) as $i) {
        geo()->getLocation("203.0.113.{$i}");
    }

    // Fresh IPs no longer reach the provider while the circuit is open.
    geo()->getLocation('203.0.113.99');
    geo()->getLocation('198.51.100.7');

    expect($state['calls'])->toBe(5);
});

it('resumes lookups after the circuit breaker cooldown', function () {
    $state = ['calls' => 0, 'up' => false];
    fakeFlakyProvider($state);

    foreach (range(1, 5) as $i) {
        geo()->getLocation("203.0.113.{$i}");
    }

    $state['up'] = true;
    expect(geo()->getLocation('198.51.100.8')['country'])->toBe('Unknown'); // still cooling down

    $this->travel(61)->seconds();

    expect(geo()->getLocation('198.51.100.9')['country'])->toBe('Germany');
});

it('caches successful lookups', function () {
    Http::fake(['*' => Http::response(providerOk())]);

    geo()->getLocation('203.0.113.30');
    geo()->getLocation('203.0.113.30');

    Http::assertSentCount(1);
});

it('blocks unknown locations by default when geo-fencing is on', function () {
    config([
        'sentinel-log.geo_fencing.enabled'           => true,
        'sentinel-log.geo_fencing.allowed_countries' => ['France'],
        'sentinel-log.geo_test_ip'                   => '203.0.113.40',
    ]);
    Http::fake(fn () => throw new ConnectionException('provider down'));

    expect(fn () => app(BruteForceProtectionService::class)->checkGeoFence())
        ->toThrow(HttpException::class);
});

it('lets unknown locations through when block_unknown is false', function () {
    config([
        'sentinel-log.geo_fencing.enabled'           => true,
        'sentinel-log.geo_fencing.allowed_countries' => ['France'],
        'sentinel-log.geo_fencing.block_unknown'     => false,
        'sentinel-log.geo_test_ip'                   => '203.0.113.41',
    ]);
    Http::fake(fn () => throw new ConnectionException('provider down'));

    app(BruteForceProtectionService::class)->checkGeoFence();

    expect(true)->toBeTrue();
});

it('still blocks a known disallowed country when block_unknown is false', function () {
    config([
        'sentinel-log.geo_fencing.enabled'           => true,
        'sentinel-log.geo_fencing.allowed_countries' => ['France'],
        'sentinel-log.geo_fencing.block_unknown'     => false,
        'sentinel-log.geo_test_ip'                   => '203.0.113.42',
    ]);
    Http::fake(['*' => Http::response(providerOk('Germany', 'Berlin'))]);

    expect(fn () => app(BruteForceProtectionService::class)->checkGeoFence())
        ->toThrow(HttpException::class);
});
