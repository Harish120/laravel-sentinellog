<?php

declare(strict_types=1);

use Harryes\SentinelLog\Events\AccountThrottled;
use Harryes\SentinelLog\Events\GeoFenceBlocked;
use Harryes\SentinelLog\Events\IpBlocked;
use Harryes\SentinelLog\Events\LocationLoginDenied;
use Harryes\SentinelLog\Events\NewDeviceDetected;
use Harryes\SentinelLog\Events\RecoveryCodeUsed;
use Harryes\SentinelLog\Events\SessionHijacked;
use Harryes\SentinelLog\Events\TwoFactorLockedOut;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Services\LocationVerificationService;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Symfony\Component\HttpKernel\Exception\HttpException;

beforeEach(function () {
    Notification::fake();
    config([
        'sentinel-log.brute_force.enabled'      => true,
        'sentinel-log.brute_force.threshold'    => 3,
        'sentinel-log.brute_force.ip_threshold' => 6,
        'sentinel-log.brute_force.window'       => 15,
        'sentinel-log.brute_force.allowlist'    => [],
        'sentinel-log.two_factor.max_attempts'  => 3,
    ]);
});

function guessPassword(string $email): ?int
{
    try {
        Auth::attempt(['email' => $email, 'password' => 'wrong']);
    } catch (HttpException $e) {
        return $e->getStatusCode();
    }

    return null;
}

function twoFactorUser(string $email = 'user@example.com'): Tests\Fixtures\User
{
    return makeUser([
        'email'                 => $email,
        'two_factor_secret'     => app(TwoFactorAuthenticationService::class)->generateSecret(),
        'two_factor_enabled_at' => now(),
    ]);
}

it('fires AccountThrottled once, when an account reaches the limit', function () {
    Event::fake([AccountThrottled::class]);
    $user = makeUser(['email' => 'victim@example.com']);

    foreach (range(1, 5) as $i) {
        guessPassword('victim@example.com');
    }

    Event::assertDispatchedTimes(AccountThrottled::class, 1);
    Event::assertDispatched(AccountThrottled::class, fn (AccountThrottled $e) => $e->user?->is($user)
        && $e->ip === '127.0.0.1'
        && $e->attempts === 3);
});

it('fires AccountThrottled without a user for unknown accounts', function () {
    Event::fake([AccountThrottled::class]);

    foreach (range(1, 3) as $i) {
        guessPassword('nobody@example.com');
    }

    Event::assertDispatched(AccountThrottled::class, fn (AccountThrottled $e) => $e->user === null);
});

it('fires IpBlocked when an IP is blocked for password spraying', function () {
    Event::fake([IpBlocked::class]);

    foreach (range(1, 6) as $i) {
        guessPassword("user{$i}@example.com");
    }

    Event::assertDispatchedTimes(IpBlocked::class, 1);
    Event::assertDispatched(IpBlocked::class, fn (IpBlocked $e) => $e->ip === '127.0.0.1'
        && $e->block->ip_address === '127.0.0.1'
        && $e->block->expires_at->isFuture());
});

it('fires GeoFenceBlocked once per window, not for every refused request', function () {
    Event::fake([GeoFenceBlocked::class]);
    config([
        'sentinel-log.geo_fencing.enabled'           => true,
        'sentinel-log.geo_fencing.allowed_countries' => ['Canada'],
    ]);
    makeUser(['email' => 'traveller@example.com']);

    guessPassword('traveller@example.com');
    guessPassword('traveller@example.com');

    Event::assertDispatchedTimes(GeoFenceBlocked::class, 1);
    Event::assertDispatched(GeoFenceBlocked::class, fn (GeoFenceBlocked $e) => $e->ip === '127.0.0.1'
        && $e->user instanceof Tests\Fixtures\User
        && $e->user->email === 'traveller@example.com'
        && array_key_exists('country', $e->location));
});

it('fires TwoFactorLockedOut once per lockout', function () {
    Event::fake([TwoFactorLockedOut::class]);
    $user    = twoFactorUser();
    $service = app(TwoFactorAuthenticationService::class);

    foreach (range(1, 6) as $i) {
        $service->attempt($user, 'not-a-code');
    }

    Event::assertDispatchedTimes(TwoFactorLockedOut::class, 1);
    Event::assertDispatched(TwoFactorLockedOut::class, fn (TwoFactorLockedOut $e) => $e->user->is($user)
        && $e->secondsUntilUnlocked > 0);
});

it('fires RecoveryCodeUsed with the number of codes left', function () {
    Event::fake([RecoveryCodeUsed::class]);
    $user    = twoFactorUser();
    $service = app(TwoFactorAuthenticationService::class);
    $codes   = $service->generateRecoveryCodes($user);

    $service->attemptRecoveryCode($user, 'AAAA-AAAA-AAAA-AAAA');
    Event::assertNotDispatched(RecoveryCodeUsed::class);

    $service->attemptRecoveryCode($user, $codes[0]);
    Event::assertDispatched(RecoveryCodeUsed::class, fn (RecoveryCodeUsed $e) => $e->user->is($user)
        && $e->remaining === 7);
});

it('fires NewDeviceDetected even when the new-device alert is turned off', function () {
    Event::fake([NewDeviceDetected::class]);
    config(['sentinel-log.notifications.new_device.enabled' => false]);
    $user = makeUser();
    AuthenticationLog::create([
        'authenticatable_id'   => $user->id,
        'authenticatable_type' => get_class($user),
        'event_name'           => 'login',
        'is_successful'        => true,
        'device_info'          => ['token' => 'old-known-token'],
        'ip_address'           => '127.0.0.1',
        'event_at'             => now()->subDay(),
    ]);

    Auth::login($user);

    Event::assertDispatched(NewDeviceDetected::class, fn (NewDeviceDetected $e) => $e->user->is($user)
        && $e->log->event_name === 'login');
});

it('does not fire NewDeviceDetected on a first login', function () {
    Event::fake([NewDeviceDetected::class]);

    Auth::login(makeUser());

    Event::assertNotDispatched(NewDeviceDetected::class);
});

it('fires SessionHijacked when a session is used from another browser', function () {
    Event::fake([SessionHijacked::class]);
    $user = makeUser();

    app(SessionTrackingService::class)->reportHijacking(
        $user,
        'tracking-id',
        Request::create('/', 'GET', server: ['REMOTE_ADDR' => '198.51.100.7']),
        'Device cookie missing'
    );

    Event::assertDispatched(SessionHijacked::class, fn (SessionHijacked $e) => $e->user->is($user)
        && $e->reason === 'Device cookie missing'
        && $e->log->ip_address === '198.51.100.7');
});

it('fires LocationLoginDenied when the user denies a login', function () {
    Event::fake([LocationLoginDenied::class]);
    $user    = makeUser();
    $service = app(LocationVerificationService::class);
    $record  = $service->create($user, '203.0.113.9', ['city' => 'Paris', 'country' => 'France'], [], 'UA', 'session-id');

    $service->deny($record->plainToken());

    Event::assertDispatched(LocationLoginDenied::class, fn (LocationLoginDenied $e) => $e->verification->is($record)
        && $e->verification->denied_at !== null);
});

it('still refuses the attempt when an app listener throws', function () {
    $reported = [];
    app(Illuminate\Contracts\Debug\ExceptionHandler::class)->reportable(function (Throwable $e) use (&$reported) {
        $reported[] = $e->getMessage();
    });
    Event::listen(AccountThrottled::class, fn () => throw new RuntimeException('listener broke'));
    makeUser(['email' => 'victim@example.com']);

    $statuses = array_map(fn () => guessPassword('victim@example.com'), range(1, 4));

    expect($statuses)->toBe([null, null, 429, 429])
        ->and($reported)->toContain('listener broke');
});

it('delivers every event to listeners of the SecurityEvent interface', function () {
    $received = [];
    Event::listen(Harryes\SentinelLog\Events\SecurityEvent::class, function (object $e) use (&$received) {
        $received[] = class_basename($e);
    });
    makeUser(['email' => 'victim@example.com']);

    foreach (range(1, 3) as $i) {
        guessPassword('victim@example.com');
    }

    expect($received)->toBe(['AccountThrottled']);
});
