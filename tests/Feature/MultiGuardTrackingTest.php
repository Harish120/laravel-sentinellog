<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Notifications\SessionHijackingDetected;
use Harryes\SentinelLog\Services\DeviceFingerprintService;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Illuminate\Cookie\CookieValuePrefix;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cookie;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use Symfony\Component\HttpFoundation\Response;
use Tests\Fixtures\User;

const BROWSER_TOKEN = 'Dev1ceTokenDev1ceTokenDev1ceTokenDev1ceTokenDev1ceTokenDev1ceTok';

beforeEach(function () {
    Notification::fake();
    config([
        'app.key'                              => 'base64:' . base64_encode(random_bytes(32)),
        'auth.providers.users.model'           => User::class,
        'auth.guards.admin'                    => ['driver' => 'session', 'provider' => 'users'],
        'sentinel-log.sessions.touch_interval' => 0,
    ]);

    Route::get('/login', fn () => 'login page')->name('login');
    // Named explicitly: under Testbench the HTTP kernel is built after the
    // package boots and resets the web group, dropping what was added to it.
    Route::middleware(['web', 'sentinel-log.sessions'])->group(function () {
        Route::post('/mg/login/{guard}', function (string $guard) {
            Auth::guard($guard)->login(User::where('email', request('email'))->firstOrFail());
            request()->session()->regenerate();

            return 'in';
        });
        Route::post('/mg/logout/{guard}', function (string $guard) {
            Auth::guard($guard)->logout();

            return 'out';
        });
        Route::get('/mg/web', fn () => Auth::user()->email ?? 'nobody')->middleware('auth:web');
        Route::get('/mg/admin', fn () => Auth::guard('admin')->user()->email ?? 'nobody')->middleware('auth:admin');
    });
    app('router')->getRoutes()->refreshNameLookups();

    makeUser(['email' => 'bob@example.com']);
    makeUser(['email' => 'root@example.com']);
});

function bob(): User
{
    return User::where('email', 'bob@example.com')->firstOrFail();
}

function root(): User
{
    return User::where('email', 'root@example.com')->firstOrFail();
}

/**
 * One request from a browser holding the session cookie and the given device
 * cookies. Guards are rebuilt so each request sees only what the session holds.
 *
 * @param array<string, string> $cookies
 * @param array<string, string> $data
 * @return TestResponse<Response>
 */
function browse(string $method, string $uri, array $cookies, array $data = []): TestResponse
{
    Auth::forgetGuards();
    config(['auth.defaults.guard' => 'web']);
    Cookie::flushQueuedCookies();

    $encrypter = app('encrypter');
    foreach ($cookies as $name => $value) {
        $cookies[$name] = $encrypter->encrypt(CookieValuePrefix::create($name, $encrypter->getKey()) . $value, false);
    }

    return test()->call($method, $uri, $data, $cookies);
}

/**
 * @return array<string, string>
 */
function realBrowser(): array
{
    return [DeviceFingerprintService::cookieName() => BROWSER_TOKEN];
}

function signInBoth(): void
{
    browse('POST', '/mg/login/web', realBrowser(), ['email' => 'bob@example.com'])->assertOk();
    browse('POST', '/mg/login/admin', realBrowser(), ['email' => 'root@example.com'])->assertOk();
}

function recordsOf(User $user): int
{
    return SentinelSession::where('authenticatable_id', $user->id)->count();
}

it('keeps a login protected after another guard logs out', function () {
    signInBoth();
    expect(recordsOf(bob()))->toBe(1)->and(recordsOf(root()))->toBe(1);

    browse('POST', '/mg/logout/admin', realBrowser())->assertOk();

    expect(recordsOf(bob()))->toBe(1)->and(recordsOf(root()))->toBe(0);
    browse('GET', '/mg/web', realBrowser())->assertOk()->assertSee('bob@example.com');
    browse('GET', '/mg/web', [])->assertRedirect('/login'); // the session cookie alone, as a thief would have
    expect(AuthenticationLog::where('event_name', 'hijacking_detected')->count())->toBe(1);
});

it('ends every login in a stolen session and alerts each user', function () {
    signInBoth();

    browse('GET', '/mg/web', [])->assertRedirect('/login');

    browse('GET', '/mg/web', realBrowser())->assertRedirect('/login');
    browse('GET', '/mg/admin', realBrowser())->assertRedirect('/login');
    expect(SentinelSession::count())->toBe(0);
    Notification::assertSentTo(bob(), SessionHijackingDetected::class);
    Notification::assertSentTo(root(), SessionHijackingDetected::class);
});

it('ends only the guard whose login was revoked', function (string $revoked, string $kept) {
    signInBoth();
    $users = ['web' => bob(), 'admin' => root()];
    app(SessionTrackingService::class)->revoke(
        SentinelSession::where('authenticatable_id', $users[$revoked]->id)->value('session_id')
    );

    // A page of the other guard is not interrupted, the revoked one is refused.
    browse('GET', "/mg/{$kept}", realBrowser())->assertOk()->assertSee($users[$kept]->email);
    browse('GET', "/mg/{$revoked}", realBrowser())->assertRedirect('/login');
    browse('GET', "/mg/{$kept}", realBrowser())->assertOk();
})->with([['admin', 'web'], ['web', 'admin']]);

it('refuses the first request of a revoked login while another guard is signed in', function () {
    signInBoth();
    app(SessionTrackingService::class)->revoke(
        SentinelSession::where('authenticatable_id', root()->id)->value('session_id')
    );

    browse('GET', '/mg/admin', realBrowser())->assertRedirect('/login');
    browse('GET', '/mg/web', realBrowser())->assertOk();
});

it('frees the slot of a login replaced by another user on the same guard', function () {
    browse('POST', '/mg/login/web', realBrowser(), ['email' => 'bob@example.com'])->assertOk();
    browse('POST', '/mg/login/web', realBrowser(), ['email' => 'root@example.com'])->assertOk();

    expect(recordsOf(bob()))->toBe(0)->and(recordsOf(root()))->toBe(1);
});

it('stops tracking on logout even when logout logging is off', function () {
    config(['sentinel-log.events.logout' => false]);
    browse('POST', '/mg/login/web', realBrowser(), ['email' => 'bob@example.com'])->assertOk();

    browse('POST', '/mg/logout/web', realBrowser())->assertOk();

    expect(recordsOf(bob()))->toBe(0)
        ->and(AuthenticationLog::where('event_name', 'logout')->count())->toBe(0);
});

// --- The device cookie follows the session cookie's scope --------------

it('replaces a device cookie left over from a narrower scope, keeping its identity', function () {
    config(['session.domain' => '.example.com']);

    // This browser got its cookie before it followed session.domain.
    $response = browse('POST', '/mg/login/web', ['sentinel_device_token' => BROWSER_TOKEN], ['email' => 'bob@example.com']);
    $cookie   = $response->assertOk()->getCookie(DeviceFingerprintService::cookieName());

    expect($cookie)->not->toBeNull()
        ->and($cookie->getName())->not->toBe('sentinel_device_token')
        ->and($cookie->getDomain())->toBe('.example.com')
        ->and($cookie->getValue())->toBe(BROWSER_TOKEN);

    // Another subdomain sees the shared cookie, and possibly a stale one of its own.
    browse('GET', '/mg/web', realBrowser())->assertOk();
    browse('GET', '/mg/web', realBrowser() + ['sentinel_device_token' => Str::random(64)])->assertOk();
    expect(AuthenticationLog::where('event_name', 'hijacking_detected')->count())->toBe(0);
});

it('keeps users signed in when the session cookie settings change', function () {
    browse('POST', '/mg/login/web', realBrowser(), ['email' => 'bob@example.com'])->assertOk();
    config(['session.domain' => '.example.com']);

    browse('GET', '/mg/web', ['sentinel_device_token' => BROWSER_TOKEN])->assertOk();
    browse('GET', '/mg/web', ['sentinel_device_token' => Str::random(64)])->assertRedirect('/login');
});

it('keeps the cookie name for default settings and sends it cross-site when sessions are', function () {
    expect(DeviceFingerprintService::cookieName())->toBe('sentinel_device_token');

    config(['session.same_site' => 'none', 'session.secure' => true]);
    browse('POST', '/mg/login/web', [], ['email' => 'bob@example.com']);

    expect(Cookie::queued(DeviceFingerprintService::cookieName())?->getSameSite())->toBe('none');
});
