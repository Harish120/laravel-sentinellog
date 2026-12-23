<?php

declare(strict_types=1);

use Harryes\SentinelLog\Events\SessionHijacked;
use Harryes\SentinelLog\Middleware\TrackSessionActivity;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Notifications\SessionHijackingDetected;
use Harryes\SentinelLog\Services\DeviceFingerprintService;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Str;

const DEVICE_COOKIE = 'sentinel_device_token';

beforeEach(function () {
    Http::fake();
    Notification::fake();
    config([
        'sentinel-log.sessions.enabled'        => true,
        'sentinel-log.sessions.touch_interval' => 0,
        'sentinel-log.sessions.device_binding' => true,
        'sentinel-log.sessions.binding_action' => 'logout',
        'session.lifetime'                     => 120,
    ]);
});

/**
 * Log in from a browser that already holds the given device token
 * (or, with null, a browser that has never visited before).
 */
function loginFromDevice(mixed $user, ?string $token): void
{
    if ($token !== null) {
        app('request')->cookies->set(DEVICE_COOKIE, $token);
    }

    Auth::login($user);
    session()->regenerate();
}

/**
 * Send one request through the activity middleware with the current session
 * cookie, as a browser holding $token (null: no device cookie at all).
 * Returns 'ok' or 'logged-out'.
 */
function requestAs(?string $token, string $ip = '198.51.100.7'): string
{
    $cookies = $token === null ? [] : [DEVICE_COOKIE => $token];
    $request = Request::create('/dashboard', 'GET', [], $cookies, [], ['REMOTE_ADDR' => $ip]);
    $request->setLaravelSession(app('session.store'));

    try {
        app(TrackSessionActivity::class)->handle($request, fn () => response('ok'));

        return 'ok';
    } catch (AuthenticationException) {
        return 'logged-out';
    }
}

function hijackLogs(): int
{
    return AuthenticationLog::where('event_name', 'hijacking_detected')->count();
}

it('keeps the real browser signed in', function () {
    $token = Str::random(64);
    $user  = makeUser();
    loginFromDevice($user, $token);

    expect(requestAs($token))->toBe('ok')
        ->and(requestAs($token))->toBe('ok')
        ->and(Auth::check())->toBeTrue()
        ->and(hijackLogs())->toBe(0);

    Notification::assertNotSentTo($user, SessionHijackingDetected::class);
});

it('does not treat signing in on a second device as hijacking', function () {
    Event::fake([SessionHijacked::class]);
    $user = makeUser();

    // Already signed in on a laptop in another city, active a minute ago.
    SentinelSession::create([
        'authenticatable_id'   => $user->id,
        'authenticatable_type' => $user::class,
        'session_id'           => 'laptop-session',
        'ip_address'           => '203.0.113.20',
        'device_info'          => ['hash' => 'laptop-device'],
        'location'             => ['lat' => 48.85, 'lon' => 2.35, 'city' => 'Paris'],
        'last_activity'        => now()->subMinute(),
    ]);

    // Now signs in on a phone.
    $phone = Str::random(64);
    loginFromDevice($user, $phone);

    expect(hijackLogs())->toBe(0)
        ->and(SentinelSession::where('authenticatable_id', $user->id)->count())->toBe(2)
        ->and(requestAs($phone))->toBe('ok');

    Notification::assertNotSentTo($user, SessionHijackingDetected::class);
    Event::assertNotDispatched(SessionHijacked::class);
});

it('logs out a stolen session cookie replayed without the device cookie', function () {
    $token = Str::random(64);
    $user  = makeUser();
    loginFromDevice($user, $token);
    $trackingId = app(SessionTrackingService::class)->currentTrackingId();

    expect(requestAs(null, '203.0.113.66'))->toBe('logged-out')
        ->and(Auth::check())->toBeFalse()
        ->and(SentinelSession::where('session_id', $trackingId)->exists())->toBeFalse()
        ->and(app(SessionTrackingService::class)->isRevoked($trackingId))->toBeTrue()
        ->and(hijackLogs())->toBe(1);

    $log = AuthenticationLog::where('event_name', 'hijacking_detected')->first();
    expect($log->ip_address)->toBe('203.0.113.66')
        ->and($log->session_id)->toBe($trackingId);

    // The alert describes the attacker's request, not the original login.
    Notification::assertSentTo(
        $user,
        SessionHijackingDetected::class,
        fn (SessionHijackingDetected $n) => $n->toArray($user)['ip_address'] === '203.0.113.66',
    );
});

it('logs out a stolen session cookie replayed with a different device cookie', function () {
    $user = makeUser();
    loginFromDevice($user, Str::random(64));

    expect(requestAs(Str::random(64)))->toBe('logged-out')
        ->and(hijackLogs())->toBe(1);
});

it('treats a different device cookie as hijacking even before the binding is confirmed', function () {
    $user = makeUser();
    loginFromDevice($user, null); // brand-new browser: token minted, not yet confirmed

    expect(session(SessionTrackingService::BINDING_CONFIRMED_KEY))->toBeFalse()
        ->and(requestAs(Str::random(64)))->toBe('logged-out');
});

it('tolerates a missing device cookie until the browser has sent it once', function () {
    $user = makeUser();
    loginFromDevice($user, null);
    $minted = Cookie::queued(DEVICE_COOKIE)?->getValue();
    expect($minted)->toBeString();

    // The new cookie may not have reached the browser yet.
    expect(requestAs(null))->toBe('ok');

    // The real browser sends it: the binding is now confirmed...
    expect(requestAs($minted))->toBe('ok')
        ->and(session(SessionTrackingService::BINDING_CONFIRMED_KEY))->toBeTrue();

    // ...so the session without it is no longer accepted.
    expect(requestAs(null))->toBe('logged-out');
});

it('confirms the binding at login when the browser already had its device cookie', function () {
    $user = makeUser();
    loginFromDevice($user, Str::random(64));

    expect(session(SessionTrackingService::BINDING_CONFIRMED_KEY))->toBeTrue()
        ->and(requestAs(null))->toBe('logged-out');
});

it('ends the real user\'s copy of a hijacked session too', function () {
    $token = Str::random(64);
    $user  = makeUser();
    loginFromDevice($user, $token);
    $trackingId = app(SessionTrackingService::class)->currentTrackingId();

    requestAs(null);

    // The real browser's cookie still names the same session; it is revoked.
    expect(app(SessionTrackingService::class)->isRevoked($trackingId))->toBeTrue();
});

it('only alerts in notify mode, and only once per session', function () {
    config(['sentinel-log.sessions.binding_action' => 'notify']);
    $user = makeUser();
    loginFromDevice($user, Str::random(64));

    expect(requestAs(null))->toBe('ok')
        ->and(requestAs(null))->toBe('ok')
        ->and(requestAs(Str::random(64)))->toBe('ok')
        ->and(Auth::check())->toBeTrue()
        ->and(hijackLogs())->toBe(1);

    Notification::assertSentToTimes($user, SessionHijackingDetected::class, 1);
});

it('does not alert when hijacking notifications are disabled, but still logs out', function () {
    config(['sentinel-log.notifications.session_hijacking.enabled' => false]);
    $user = makeUser();
    loginFromDevice($user, Str::random(64));

    expect(requestAs(null))->toBe('logged-out')
        ->and(hijackLogs())->toBe(1);

    Notification::assertNotSentTo($user, SessionHijackingDetected::class);
});

it('can be turned off', function () {
    config(['sentinel-log.sessions.device_binding' => false]);
    $user = makeUser();
    loginFromDevice($user, Str::random(64));

    expect(requestAs(null))->toBe('ok')
        ->and(hijackLogs())->toBe(0);
});

it('leaves sessions tracked before device binding existed alone', function () {
    $user = makeUser();
    loginFromDevice($user, Str::random(64));
    session()->forget([SessionTrackingService::BINDING_KEY, SessionTrackingService::BINDING_CONFIRMED_KEY]);

    expect(requestAs(null))->toBe('ok')
        ->and(hijackLogs())->toBe(0);
});

it('mints exactly one device token per login', function () {
    $user = makeUser();
    loginFromDevice($user, null);

    $queued  = Cookie::queued(DEVICE_COOKIE)?->getValue();
    $tracked = SentinelSession::first()?->device_info['token'] ?? null;
    $logged  = AuthenticationLog::where('event_name', 'login')->first()?->device_info['token'] ?? null;

    // Records hold only the token's hash, but it must be the
    // hash of the one cookie the browser actually received.
    expect($queued)->toBeString()
        ->and($tracked)->toBe(hash('sha256', (string) $queued))
        ->and($logged)->toBe(hash('sha256', (string) $queued));
});

it('scopes the device cookie like the session cookie', function () {
    config(['session.domain' => '.example.com', 'session.path' => '/app']);
    loginFromDevice(makeUser(), null);

    $cookie = Cookie::queued(DeviceFingerprintService::cookieName(), null, '/app');

    expect($cookie)->not->toBeNull()
        ->and($cookie->getDomain())->toBe('.example.com')
        ->and($cookie->getPath())->toBe('/app');
});
