<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\BlockedIp;
use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use Symfony\Component\HttpKernel\Exception\HttpException;

beforeEach(function () {
    config([
        // Tests come from localhost, whose country is "Local": not allowed here.
        'sentinel-log.geo_fencing.enabled'           => true,
        'sentinel-log.geo_fencing.allowed_countries' => ['Canada'],
        'sentinel-log.brute_force.enabled'           => true,
        'sentinel-log.brute_force.threshold'         => 3,
        'sentinel-log.brute_force.ip_threshold'      => 6,
        'sentinel-log.brute_force.window'            => 15,
        'sentinel-log.brute_force.allowlist'         => [],
        'sentinel-log.two_factor.max_attempts'       => 3,
        'sentinel-log.two_factor.decay_minutes'      => 15,
    ]);
});

function fencedAttempt(string $email, string $password = 'wrong'): ?int
{
    try {
        Auth::attempt(['email' => $email, 'password' => $password]);
    } catch (HttpException $e) {
        return $e->getStatusCode();
    }

    return null;
}

function rowsOf(string $event): int
{
    return AuthenticationLog::where('event_name', $event)->count();
}

it('throttles guesses from a geo-fenced country like any others', function () {
    makeUser(['email' => 'victim@example.com']);

    $statuses = array_map(fn () => fencedAttempt('victim@example.com'), range(1, 5));

    expect($statuses)->toBe([403, 403, 429, 429, 429])
        ->and(rowsOf('failed'))->toBe(3)
        ->and(rowsOf('geo_fence_blocked'))->toBe(1);
});

it('blocks an IP that sprays accounts from a geo-fenced country', function () {
    foreach (range(1, 8) as $i) {
        fencedAttempt("nobody{$i}@example.com");
    }

    expect(BlockedIp::count())->toBe(1)
        ->and(rowsOf('failed'))->toBe(6);
});

it('logs a geo-fenced visitor once per window, not once per request', function () {
    Route::middleware('sentinel-log.geofence')->get('/fenced', fn () => 'in');

    foreach (range(1, 5) as $i) {
        $this->get('/fenced')->assertForbidden();
    }
    expect(rowsOf('geo_fence_blocked'))->toBe(1);

    $this->call('GET', '/fenced', server: ['REMOTE_ADDR' => '10.0.0.9'])->assertForbidden();
    expect(rowsOf('geo_fence_blocked'))->toBe(2); // another visitor has their own entry

    $this->travel(16)->minutes();
    $this->get('/fenced')->assertForbidden();
    expect(rowsOf('geo_fence_blocked'))->toBe(3);
});

it('logs each geo-fenced account separately', function () {
    foreach (['a@example.com', 'b@example.com'] as $email) {
        makeUser(['email' => $email]);
        expect(fencedAttempt($email, 'password'))->toBe(403)
            ->and(fencedAttempt($email, 'password'))->toBe(403);
    }

    expect(rowsOf('geo_fence_blocked'))->toBe(2);
});

it('logs a 2FA lockout once, and again for the next lockout', function () {
    $service = app(TwoFactorAuthenticationService::class);
    $user    = makeUser(['two_factor_secret' => $service->generateSecret(), 'two_factor_enabled_at' => now()]);

    $lockOut = function () use ($service, $user) {
        foreach (range(1, 8) as $i) {
            expect($service->attempt($user, 'not-a-code'))->toBeFalse();
        }
    };

    $lockOut();
    expect(rowsOf('2fa_failed'))->toBe(3)->and(rowsOf('2fa_locked'))->toBe(1);

    $this->travel(16)->minutes();
    $lockOut();
    expect(rowsOf('2fa_failed'))->toBe(6)->and(rowsOf('2fa_locked'))->toBe(2);
});
