<?php

declare(strict_types=1);

use Harryes\SentinelLog\Events\DeviceTrusted;
use Harryes\SentinelLog\Middleware\EnforceTwoFactorAuthentication;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\LocationVerification;
use Harryes\SentinelLog\Models\TrustedDevice;
use Harryes\SentinelLog\Services\LocationVerificationService;
use Harryes\SentinelLog\Services\TrustedDeviceService;
use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cookie;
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

/**
 * Sign in and pass the 2FA challenge with a real code. $step picks a later
 * 30-second code, because a code that was already used is refused.
 */
function passTwoFactor(User $user, int $step = 0): void
{
    Auth::login($user);
    $twoFactor = app(TwoFactorAuthenticationService::class);
    $code      = $twoFactor->generateCode((string) $user->two_factor_secret, (int) floor(time() / 30) + $step);

    expect($twoFactor->attempt($user, $code))->toBeTrue();
}

/** Trust the current browser and return the trust cookie it was given. */
function trustAndGetCookie(User $user): string
{
    expect(app(TrustedDeviceService::class)->trust($user))->toBeInstanceOf(TrustedDevice::class);

    return Cookie::queued(TrustedDeviceService::cookieName($user))->getValue();
}

/** The browser sends this trust cookie for this user (null: none). */
function sendsTrustCookie(User $user, ?string $token): void
{
    app('request')->cookies->remove(TrustedDeviceService::cookieName($user));
    if ($token !== null) {
        app('request')->cookies->set(TrustedDeviceService::cookieName($user), $token);
    }
}

/** A fresh login: new session, no 2FA pass yet. */
function freshLogin(User $user): void
{
    Auth::logout();
    session()->flush();
    Auth::login($user);
}

/**
 * Run the 2FA middleware as a browser that sends $cookies.
 *
 * @param array<string, string> $cookies
 */
function reachesApp(array $cookies = []): bool
{
    $request = Request::create('/dashboard', 'GET', [], $cookies);
    $request->setLaravelSession(app('session.store'));
    $request->setUserResolver(fn () => Auth::user());

    return app(EnforceTwoFactorAuthentication::class)
        ->handle($request, fn () => response('dashboard'))
        ->getContent() === 'dashboard';
}

/** @return array<string, string> */
function trustCookieFor(User $user, string $token): array
{
    return [TrustedDeviceService::cookieName($user) => $token];
}

it('skips the 2FA challenge on a trusted browser', function () {
    $user = trustedDeviceUser();
    passTwoFactor($user);
    $token = trustAndGetCookie($user);

    freshLogin($user);

    expect(reachesApp(trustCookieFor($user, $token)))->toBeTrue()
        ->and(app(TwoFactorAuthenticationService::class)->isVerified($user))->toBeTrue()
        ->and(AuthenticationLog::where('event_name', '2fa_trusted_device')->count())->toBe(1)
        ->and(TrustedDevice::first()->last_used_at)->not->toBeNull();
});

it('still asks for 2FA on other browsers', function () {
    $user = trustedDeviceUser();
    passTwoFactor($user);
    trustAndGetCookie($user);

    freshLogin($user);
    expect(reachesApp())->toBeFalse()
        ->and(reachesApp(trustCookieFor($user, Str::random(64))))->toBeFalse();
});

it('trusts a browser for one user only', function () {
    $alice = trustedDeviceUser('alice@example.com');
    $bob   = trustedDeviceUser('bob@example.com');
    passTwoFactor($alice);
    $token = trustAndGetCookie($alice);

    freshLogin($bob);

    expect(TrustedDeviceService::cookieName($alice))->not->toBe(TrustedDeviceService::cookieName($bob))
        ->and(reachesApp(trustCookieFor($alice, $token)))->toBeFalse()
        ->and(reachesApp(trustCookieFor($bob, $token)))->toBeFalse();
});

it('only trusts a browser in a session that passed 2FA', function () {
    $user = trustedDeviceUser();
    Auth::login($user);

    expect(app(TrustedDeviceService::class)->trust($user))->toBeNull()
        ->and(TrustedDevice::count())->toBe(0)
        ->and(Cookie::hasQueued(TrustedDeviceService::cookieName($user)))->toBeFalse();
});

it('gives each trusted browser a fresh cookie and never reuses one it sent', function () {
    $user = trustedDeviceUser();

    // A cookie planted in the browser by someone else, e.g. from a sibling subdomain.
    $planted = Str::random(64);
    sendsTrustCookie($user, $planted);
    passTwoFactor($user);
    $token = trustAndGetCookie($user);

    expect($token)->not->toBe($planted)
        ->and(strlen($token))->toBe(64);

    freshLogin($user);
    expect(reachesApp(trustCookieFor($user, $planted)))->toBeFalse()
        ->and(reachesApp(trustCookieFor($user, $token)))->toBeTrue();
});

it('issues an HttpOnly trust cookie that lasts as long as the trust', function () {
    $user = trustedDeviceUser();
    passTwoFactor($user);
    trustAndGetCookie($user);

    $cookie = Cookie::queued(TrustedDeviceService::cookieName($user));

    expect($cookie->isHttpOnly())->toBeTrue()
        ->and($cookie->getExpiresTime())->toBeGreaterThan(now()->addDays(29)->getTimestamp())
        ->and($cookie->getExpiresTime())->toBeLessThanOrEqual(now()->addDays(30)->getTimestamp() + 5);
});

it('stops trusting a browser after the configured number of days', function () {
    $user = trustedDeviceUser();
    passTwoFactor($user);
    $token = trustAndGetCookie($user);

    $this->travel(31)->days();
    freshLogin($user);

    expect(reachesApp(trustCookieFor($user, $token)))->toBeFalse();
});

it('stops trusting browsers when the 2FA secret changes', function () {
    $user = trustedDeviceUser();
    passTwoFactor($user);
    $token = trustAndGetCookie($user);

    // 2FA turned off and on again: a new secret.
    $user->update(['two_factor_secret' => app(TwoFactorAuthenticationService::class)->generateSecret()]);
    freshLogin($user->fresh());

    expect(reachesApp(trustCookieFor($user, $token)))->toBeFalse();
});

it('stops trusting browsers when the password changes', function () {
    $user = trustedDeviceUser();
    passTwoFactor($user);
    $token = trustAndGetCookie($user);

    // Changed or reset, whether or not the app revokes trusted devices itself.
    $user->update(['password' => bcrypt('a-new-password')]);
    freshLogin($user->fresh());

    expect(reachesApp(trustCookieFor($user, $token)))->toBeFalse();
});

it('ignores trusted browsers when the feature is turned off', function () {
    $user = trustedDeviceUser();
    passTwoFactor($user);
    $token = trustAndGetCookie($user);

    config(['sentinel-log.two_factor.trusted_devices.enabled' => false]);
    freshLogin($user);

    expect(reachesApp(trustCookieFor($user, $token)))->toBeFalse()
        ->and(app(TrustedDeviceService::class)->trust($user))->toBeNull();
});

it('stores only a hash of the trust cookie', function () {
    $user = trustedDeviceUser();
    passTwoFactor($user);
    $token = trustAndGetCookie($user);

    $row = TrustedDevice::first();
    expect($row->token_hash)->toBe(hash('sha256', $token))
        ->and(json_encode(TrustedDevice::all()->makeVisible(['token_hash', 'credentials_fingerprint'])->toArray()))->not->toContain($token)
        ->and($row->toArray())->not->toHaveKeys(['token_hash', 'credentials_fingerprint']);
});

it('trusting the same browser again replaces its old trust', function () {
    $user = trustedDeviceUser();
    passTwoFactor($user);
    $first = trustAndGetCookie($user);

    sendsTrustCookie($user, $first);
    $second = trustAndGetCookie($user);

    freshLogin($user);
    expect(TrustedDevice::count())->toBe(1)
        ->and(reachesApp(trustCookieFor($user, $first)))->toBeFalse()
        ->and(reachesApp(trustCookieFor($user, $second)))->toBeTrue();
});

it('lists a user\'s trusted browsers with the current one marked', function () {
    $user    = trustedDeviceUser();
    $service = app(TrustedDeviceService::class);
    passTwoFactor($user);
    trustAndGetCookie($user);             // a laptop
    freshLogin($user);
    passTwoFactor($user, 1);
    $phone = trustAndGetCookie($user);    // this browser

    trustedDeviceUser('other@example.com'); // has no devices
    sendsTrustCookie($user, $phone);

    $devices = $service->devices($user);

    expect($devices)->toHaveCount(2)
        ->and($devices->first()->is_current)->toBeTrue()
        ->and($devices->last()->is_current)->toBeFalse()
        ->and($devices->first()->toArray())->toHaveKeys(['id', 'name', 'ip_address', 'last_used_at', 'expires_at', 'is_current']);
});

it('revokes one trusted browser or all of them, only for their owner', function () {
    $user    = trustedDeviceUser();
    $other   = trustedDeviceUser('other@example.com');
    $service = app(TrustedDeviceService::class);

    passTwoFactor($user);
    $mine = $service->trust($user);
    freshLogin($other);
    passTwoFactor($other);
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
    passTwoFactor($user);

    $device = app(TrustedDeviceService::class)->trust($user);

    Event::assertDispatched(DeviceTrusted::class, fn (DeviceTrusted $e) => $e->user->is($user) && $e->device->is($device));
    expect(AuthenticationLog::where('event_name', 'device_trusted')->count())->toBe(1);
});

it('stops trusting all of a user\'s browsers when they deny a login from the location email', function () {
    $user  = trustedDeviceUser();
    $other = trustedDeviceUser('other@example.com');
    passTwoFactor($user);
    trustAndGetCookie($user);
    freshLogin($user);
    passTwoFactor($user, 1);
    trustAndGetCookie($user);
    freshLogin($other);
    passTwoFactor($other);
    trustAndGetCookie($other);

    LocationVerification::create([
        'authenticatable_type' => $user::class,
        'authenticatable_id'   => $user->id,
        'token'                => hash('sha256', $link = Str::random(64)),
        'session_id'           => 'attacker-session',
        'ip_address'           => '203.0.113.5',
        'expires_at'           => now()->addMinutes(30),
    ]);

    // Someone else signed in with the password, and may have trusted any browser.
    expect(app(LocationVerificationService::class)->deny($link))->not->toBeNull()
        ->and(TrustedDevice::where('authenticatable_id', $user->id)->count())->toBe(0)
        ->and(TrustedDevice::where('authenticatable_id', $other->id)->count())->toBe(1);
});

it('prunes expired trusted browsers', function () {
    $user = trustedDeviceUser();
    passTwoFactor($user);
    trustAndGetCookie($user);

    $this->travel(31)->days();
    $this->artisan('sentinel-log:prune')->assertSuccessful();

    expect(TrustedDevice::count())->toBe(0);
});
