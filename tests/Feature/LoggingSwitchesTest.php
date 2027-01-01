<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\BlockedIp;
use Harryes\SentinelLog\Models\SentinelSession;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpKernel\Exception\HttpException;

beforeEach(function () {
    config([
        'sentinel-log.brute_force.enabled'      => true,
        'sentinel-log.brute_force.threshold'    => 3,
        'sentinel-log.brute_force.ip_threshold' => 6,
        'sentinel-log.brute_force.window'       => 15,
        'sentinel-log.brute_force.allowlist'    => [],
    ]);
});

dataset('logging off', [
    'enabled off'        => [['sentinel-log.enabled' => false]],
    'failed/login off'   => [['sentinel-log.events.failed' => false, 'sentinel-log.events.login' => false]],
]);

function lsAttempt(string $email, string $password): ?int
{
    try {
        Auth::attempt(['email' => $email, 'password' => $password]);
    } catch (HttpException $e) {
        return $e->getStatusCode();
    }

    return null;
}

it('still throttles an account', function (array $switches) {
    config($switches);
    makeUser(['email' => 'victim@example.com']);

    $statuses = array_map(fn () => lsAttempt('victim@example.com', 'wrong'), range(1, 3));

    expect($statuses)->toBe([null, null, 429])
        ->and(lsAttempt('victim@example.com', 'password'))->toBe(429)
        ->and(Auth::check())->toBeFalse();
})->with('logging off');

it('still blocks a spraying IP', function (array $switches) {
    config($switches);

    foreach (range(1, 6) as $i) {
        lsAttempt("nobody{$i}@example.com", 'wrong');
    }

    expect(BlockedIp::count())->toBe(1);
})->with('logging off');

it('still refuses a login from a blocked IP', function (array $switches) {
    config($switches);
    makeUser(['email' => 'user@example.com']);
    BlockedIp::create(['ip_address' => '127.0.0.1', 'blocked_at' => now(), 'expires_at' => now()->addHour()]);

    expect(lsAttempt('user@example.com', 'password'))->toBe(403)
        ->and(Auth::check())->toBeFalse();
})->with('logging off');

it('still tracks sessions and enforces the session limit', function (array $switches) {
    config($switches + ['sentinel-log.sessions.max_active' => 1]);
    $user = makeUser(['email' => 'user@example.com']);

    expect(lsAttempt('user@example.com', 'password'))->toBeNull()
        ->and(SentinelSession::count())->toBe(1);

    session()->flush();
    Auth::forgetGuards();
    session()->setId(str_repeat('b', 40));

    expect(lsAttempt('user@example.com', 'password'))->toBe(403)
        ->and(SentinelSession::where('authenticatable_id', $user->id)->count())->toBe(1);
})->with('logging off');

it('still applies the geo-fence to logins and failed logins', function (array $switches) {
    // Tests come from localhost, whose country is "Local": not allowed here.
    config($switches + [
        'sentinel-log.geo_fencing.enabled'           => true,
        'sentinel-log.geo_fencing.allowed_countries' => ['Canada'],
    ]);
    makeUser(['email' => 'user@example.com']);

    expect(lsAttempt('user@example.com', 'wrong'))->toBe(403)
        ->and(lsAttempt('user@example.com', 'password'))->toBe(403)
        ->and(Auth::check())->toBeFalse();
})->with('logging off');

it('writes nothing to the log with enabled off', function () {
    config([
        'sentinel-log.enabled'                       => false,
        'sentinel-log.geo_fencing.enabled'           => true,
        'sentinel-log.geo_fencing.allowed_countries' => ['Canada'],
    ]);
    makeUser(['email' => 'user@example.com']);

    lsAttempt('user@example.com', 'wrong');
    lsAttempt('user@example.com', 'password');

    config(['sentinel-log.geo_fencing.enabled' => false]);
    lsAttempt('user@example.com', 'password');
    Auth::logout();

    expect(AuthenticationLog::count())->toBe(0);
});

it('skips only the event that is switched off', function () {
    config(['sentinel-log.events.login' => false]);
    makeUser(['email' => 'user@example.com']);

    lsAttempt('user@example.com', 'wrong');
    lsAttempt('user@example.com', 'password');
    Auth::logout();

    expect(AuthenticationLog::pluck('event_name')->all())->toBe(['failed', 'logout']);
});
