<?php

declare(strict_types=1);

use Harryes\SentinelLog\Events\DeviceTrusted;
use Harryes\SentinelLog\Middleware\EnforceTwoFactorAuthentication;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\LocationVerification;
use Harryes\SentinelLog\Models\TrustedDevice;
use Harryes\SentinelLog\Services\DeviceFingerprintService;
use Harryes\SentinelLog\Services\LocationVerificationService;
use Harryes\SentinelLog\Services\TrustedDeviceService;
use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Tests\Fixtures\User;

beforeEach(function () {
    Http::fake();
    config([
        'sentinel-log.two_factor.verify_route'            => 'two-factor.verify',
        'sentinel-log.two_factor.trusted_devices.enabled' => true,
        'sentinel-log.two_factor.trusted_devices.days'    => 30,
    ]);

    Route::get('/two-factor/verify', fn () => 'challenge')->name('two-factor.verify');
    app('router')->getRoutes()->refreshNameLookups();
});

function trustedDeviceUser(string $email = 'user@example.com'): User
{
    return makeUser([
        'email'                 => $email,
        'two_factor_secret'     => app(TwoFactorAuthenticationService::class)->generateSecret(),
        'two_factor_enabled_at' => now(),
    ]);
}

/** Make the current request come from a browser holding this device token. */
function fromBrowser(string $token): void
{
    app('request')->cookies->set(DeviceFingerprintService::cookieName(), $token);
}

/** Sign in from a browser and pass the 2FA challenge with a real code. */
function signInAndPassTwoFactor(User $user, string $token): void
{
    fromBrowser($token);
    Auth::login($user);
    $twoFactor = app(TwoFactorAuthenticationService::class);
    expect($twoFactor->attempt($user, $twoFactor->generateCode((string) $user->two_factor_secret)))->toBeTrue();
}

/** A fresh login (new session, no 2FA pass yet) from a browser holding $token. */
function newLoginFrom(User $user, ?string $token): void
{
    Auth::logout();
    session()->flush();
    app('request')->cookies->remove(DeviceFingerprintService::cookieName());
    if ($token !== null) {
        fromBrowser($token);
    }
    Auth::login($user);
}

/** Run the 2FA middleware as the browser holding $token. */
function reachesApp(?string $token): bool
{
    $cookies = $token === null ? [] : [DeviceFingerprintService::cookieName() => $token];
    $request = Request::create('/dashboard', 'GET', [], $cookies);
    $request->setLaravelSession(app('session.store'));
    $request->setUserResolver(fn () => Auth::user());

    return app(EnforceTwoFactorAuthentication::class)
        ->handle($request, fn () => response('dashboard'))
        ->getContent() === 'dashboard';
}

it('skips the 2FA challenge on a trusted device', function () {
    $user   = trustedDeviceUser();
    $laptop = Str::random(64);
    signInAndPassTwoFactor($user, $laptop);

    expect(app(TrustedDeviceService::class)->trust($user))->toBeInstanceOf(TrustedDevice::class);

    newLoginFrom($user, $laptop);

    expect(reachesApp($laptop))->toBeTrue()
        ->and(app(TwoFactorAuthenticationService::class)->isVerified($user))->toBeTrue()
        ->and(AuthenticationLog::where('event_name', '2fa_trusted_device')->count())->toBe(1)
        ->and(TrustedDevice::first()->last_used_at)->not->toBeNull();
});

it('still asks for 2FA on other browsers', function () {
    $user = trustedDeviceUser();
    signInAndPassTwoFactor($user, $laptop = Str::random(64));
    app(TrustedDeviceService::class)->trust($user);

    newLoginFrom($user, $phone = Str::random(64));
    expect(reachesApp($phone))->toBeFalse();

    newLoginFrom($user, null);
    expect(reachesApp(null))->toBeFalse();
});

it('trusts a device for one user only', function () {
    $alice   = trustedDeviceUser('alice@example.com');
    $bob     = trustedDeviceUser('bob@example.com');
    $browser = Str::random(64);
    signInAndPassTwoFactor($alice, $browser);
    app(TrustedDeviceService::class)->trust($alice);

    newLoginFrom($bob, $browser);

    expect(reachesApp($browser))->toBeFalse();
});

it('only trusts a device in a session that passed 2FA', function () {
    $user = trustedDeviceUser();
    fromBrowser(Str::random(64));
    Auth::login($user);

    expect(app(TrustedDeviceService::class)->trust($user))->toBeNull()
        ->and(TrustedDevice::count())->toBe(0);
});

it('stops trusting a device after the configured number of days', function () {
    $user = trustedDeviceUser();
    signInAndPassTwoFactor($user, $laptop = Str::random(64));
    app(TrustedDeviceService::class)->trust($user);

    $this->travel(31)->days();
    newLoginFrom($user, $laptop);

    expect(reachesApp($laptop))->toBeFalse();
});

it('stops trusting devices when the 2FA secret changes', function () {
    $user = trustedDeviceUser();
    signInAndPassTwoFactor($user, $laptop = Str::random(64));
    app(TrustedDeviceService::class)->trust($user);

    // 2FA turned off and on again: a new secret.
    $user->update(['two_factor_secret' => app(TwoFactorAuthenticationService::class)->generateSecret()]);
    newLoginFrom($user->fresh(), $laptop);

    expect(reachesApp($laptop))->toBeFalse();
});

it('ignores trusted devices when the feature is turned off', function () {
    $user = trustedDeviceUser();
    signInAndPassTwoFactor($user, $laptop = Str::random(64));
    app(TrustedDeviceService::class)->trust($user);

    config(['sentinel-log.two_factor.trusted_devices.enabled' => false]);
    newLoginFrom($user, $laptop);

    expect(reachesApp($laptop))->toBeFalse()
        ->and(app(TrustedDeviceService::class)->trust($user))->toBeNull();
});

it('stores only a hash of the device token', function () {
    $user = trustedDeviceUser();
    signInAndPassTwoFactor($user, $laptop = Str::random(64));
    app(TrustedDeviceService::class)->trust($user);

    $row = TrustedDevice::first();
    expect($row->token_hash)->toBe(DeviceFingerprintService::hashToken($laptop))
        ->and(json_encode(TrustedDevice::all()->toArray()))->not->toContain($laptop)
        ->and($row->toArray())->not->toHaveKeys(['token_hash', 'secret_fingerprint']);
});

it('trusting the same device again extends it instead of adding a row', function () {
    $user = trustedDeviceUser();
    signInAndPassTwoFactor($user, Str::random(64));
    $service = app(TrustedDeviceService::class);
    $first   = $service->trust($user)->expires_at;

    $this->travel(10)->days();
    $again = $service->trust($user);

    expect(TrustedDevice::count())->toBe(1)
        ->and($again->expires_at->greaterThan($first))->toBeTrue();
});

it('lists a user\'s trusted devices with the current one marked', function () {
    $user    = trustedDeviceUser();
    $service = app(TrustedDeviceService::class);
    signInAndPassTwoFactor($user, $laptop = Str::random(64));
    $service->trust($user);
    // The second sign-in uses the next 30-second code: a used code is refused
    // (replay protection), and the check accepts one step either side.
    newLoginFrom($user, $phone = Str::random(64));
    $twoFactor = app(TwoFactorAuthenticationService::class);
    $nextCode  = $twoFactor->generateCode((string) $user->two_factor_secret, (int) floor(time() / 30) + 1);
    expect($twoFactor->attempt($user, $nextCode))->toBeTrue();
    $service->trust($user);

    trustedDeviceUser('other@example.com'); // has no devices

    $devices = $service->devices($user);

    expect($devices)->toHaveCount(2)
        ->and($devices->first()->is_current)->toBeTrue()
        ->and($devices->last()->is_current)->toBeFalse()
        ->and($devices->first()->toArray())->toHaveKeys(['id', 'name', 'ip_address', 'last_used_at', 'expires_at', 'is_current']);
});

it('revokes one trusted device or all of them, only for their owner', function () {
    $user    = trustedDeviceUser();
    $other   = trustedDeviceUser('other@example.com');
    $service = app(TrustedDeviceService::class);

    signInAndPassTwoFactor($user, Str::random(64));
    $mine = $service->trust($user);
    newLoginFrom($other, Str::random(64));
    $twoFactor = app(TwoFactorAuthenticationService::class);
    expect($twoFactor->attempt($other, $twoFactor->generateCode((string) $other->two_factor_secret)))->toBeTrue();
    $theirs = $service->trust($other);

    expect($service->revoke($user, $theirs->id))->toBeFalse()
        ->and($service->revoke($user, $mine->id))->toBeTrue()
        ->and(TrustedDevice::whereKey($mine->id)->exists())->toBeFalse()
        ->and($service->revokeAll($other))->toBe(1)
        ->and(TrustedDevice::count())->toBe(0);
});

it('dispatches DeviceTrusted', function () {
    Event::fake([DeviceTrusted::class]);
    $user = trustedDeviceUser();
    signInAndPassTwoFactor($user, Str::random(64));

    $device = app(TrustedDeviceService::class)->trust($user);

    Event::assertDispatched(DeviceTrusted::class, fn (DeviceTrusted $e) => $e->user->is($user) && $e->device->is($device));
    expect(AuthenticationLog::where('event_name', 'device_trusted')->count())->toBe(1);
});

it('stops trusting a device when the user denies its login from the location email', function () {
    $user = trustedDeviceUser();
    signInAndPassTwoFactor($user, $laptop = Str::random(64));
    app(TrustedDeviceService::class)->trust($user);

    LocationVerification::create([
        'authenticatable_type' => $user::class,
        'authenticatable_id'   => $user->id,
        'token'                => hash('sha256', $link = Str::random(64)),
        'session_id'           => 'attacker-session',
        'ip_address'           => '203.0.113.5',
        'device_info'          => ['token' => DeviceFingerprintService::hashToken($laptop)],
        'expires_at'           => now()->addMinutes(30),
    ]);

    expect(app(LocationVerificationService::class)->deny($link))->not->toBeNull()
        ->and(TrustedDevice::count())->toBe(0);
});

it('prunes expired trusted devices', function () {
    $user = trustedDeviceUser();
    signInAndPassTwoFactor($user, Str::random(64));
    app(TrustedDeviceService::class)->trust($user);

    $this->travel(31)->days();
    $this->artisan('sentinel-log:prune')->assertSuccessful();

    expect(TrustedDevice::count())->toBe(0);
});
