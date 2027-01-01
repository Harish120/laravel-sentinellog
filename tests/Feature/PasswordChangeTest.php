<?php

declare(strict_types=1);

use Harryes\SentinelLog\Events\PasswordChanged;
use Harryes\SentinelLog\Middleware\TrackSessionActivity;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Notifications\PasswordChangedAlert;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Tests\Fixtures\User;

/*
 * A user who thinks their account was taken over changes their password.
 * That has to end the attacker's access: every other session and every
 * "remember me" cookie. The session that made the change stays signed in.
 */

beforeEach(function () {
    Http::fake();
    Notification::fake();
    config([
        'sentinel-log.sessions.enabled'        => true,
        'sentinel-log.sessions.touch_interval' => 0,
        'sentinel-log.sessions.device_binding' => false,
        'session.lifetime'                     => 120,
        'app.key'                              => 'base64:' . base64_encode(random_bytes(32)), // the web group encrypts cookies
    ]);
});

function pwUser(): User
{
    $user = makeUser();
    $user->forceFill(['remember_token' => 'token-held-by-a-remembered-device'])->save();

    return $user;
}

function pwSignIn(User $user): void
{
    Auth::login($user);
    session()->regenerate();
}

function pwOtherDevice(User $user, string $id = 'other-device'): SentinelSession
{
    return SentinelSession::create([
        'session_id'           => $id,
        'authenticatable_type' => $user::class,
        'authenticatable_id'   => $user->id,
        'ip_address'           => '203.0.113.9',
        'device_info'          => [],
        'location'             => [],
        'last_activity'        => now(),
    ]);
}

/**
 * Send one request through the activity middleware with this browser's
 * session. $during runs inside the request, where the app would handle it.
 * Returns 'ok' or 'logged-out'.
 */
function pwRequest(?Closure $during = null): string
{
    $request = Request::create('/account/password', 'POST', [], [], [], ['REMOTE_ADDR' => '198.51.100.7']);
    $request->setLaravelSession(app('session.store'));

    try {
        app(TrackSessionActivity::class)->handle($request, function () use ($during) {
            $during?->__invoke();

            return response('ok');
        });

        return 'ok';
    } catch (AuthenticationException) {
        return 'logged-out';
    }
}

/** Start a new request: the guard reloads the user from the database. */
function pwNextRequest(): void
{
    Auth::forgetGuards();
}

/** Change the password the way a profile page does, in this request. */
function pwChangeOwn(): void
{
    $user = Auth::user();

    if (! $user instanceof User) {
        throw new LogicException('Sign in first.');
    }

    $user->password = bcrypt('a-new-password');
    $user->save();
}

/** The password hash as this Laravel version writes it into a remember-me cookie. */
function pwCookieHash(object $guard, string $password): string
{
    return method_exists($guard, 'hashPasswordForCookie') ? $guard->hashPasswordForCookie($password) : $password;
}

/** Change the password somewhere else: an admin panel, a reset, a script. */
function pwChangeElsewhere(User $user): void
{
    User::whereKey($user->id)->update(['password' => bcrypt('changed-elsewhere')]);
}

function pwRememberTokenWorks(User $user): bool
{
    return Auth::guard('web')->getProvider()->retrieveByToken($user->id, 'token-held-by-a-remembered-device') !== null;
}

it('signs out the other sessions when the password changes, and keeps this one', function () {
    Event::fake([PasswordChanged::class]);
    $user = pwUser();
    pwSignIn($user);
    pwOtherDevice($user);

    expect(pwRequest(fn () => pwChangeOwn()))->toBe('ok')
        ->and(app(SessionTrackingService::class)->isRevoked('other-device'))->toBeTrue()
        ->and(SentinelSession::where('session_id', 'other-device')->exists())->toBeFalse()
        ->and(pwRememberTokenWorks($user))->toBeFalse();

    pwNextRequest();
    expect(pwRequest())->toBe('ok')
        ->and(Auth::check())->toBeTrue();

    Event::assertDispatched(PasswordChanged::class, fn ($e) => $e->user->is($user));
    Notification::assertSentToTimes($user, PasswordChangedAlert::class, 1);
    expect(AuthenticationLog::where('event_name', 'password_changed')->count())->toBe(1);
});

it('signs out a session still using the old password on its next request', function () {
    $user = pwUser();
    pwSignIn($user);
    pwChangeElsewhere($user);
    pwNextRequest();

    expect(pwRequest())->toBe('logged-out')
        ->and(Auth::check())->toBeFalse();
});

it('signs out every session and ends remember-me after a password reset', function () {
    $user = pwUser();
    pwOtherDevice($user, 'laptop');
    pwOtherDevice($user, 'phone');

    event(new PasswordReset($user));

    $sessions = app(SessionTrackingService::class);
    expect($sessions->isRevoked('laptop'))->toBeTrue()
        ->and($sessions->isRevoked('phone'))->toBeTrue()
        ->and(pwRememberTokenWorks($user))->toBeFalse();

    Notification::assertSentToTimes($user, PasswordChangedAlert::class, 1);
});

it('sends one alert for one password change', function () {
    $user = pwUser();
    pwSignIn($user);

    // An app that changes the password and fires PasswordReset in the same request.
    pwRequest(function () use ($user) {
        pwChangeOwn();
        event(new PasswordReset($user->fresh()));
    });

    Notification::assertSentToTimes($user, PasswordChangedAlert::class, 1);
});

it('does not alert or sign anyone out when the password did not change', function () {
    $user = pwUser();
    pwSignIn($user);
    pwOtherDevice($user);

    expect(pwRequest())->toBe('ok');
    pwNextRequest();
    expect(pwRequest())->toBe('ok')
        ->and(app(SessionTrackingService::class)->isRevoked('other-device'))->toBeFalse()
        ->and(pwRememberTokenWorks($user))->toBeTrue();

    Notification::assertNotSentTo($user, PasswordChangedAlert::class);
});

it('keeps sessions that started before this check existed', function () {
    $user = pwUser();
    pwSignIn($user);
    session()->forget(SessionTrackingService::PASSWORD_KEY); // signed in on an older version

    expect(pwRequest())->toBe('ok')
        ->and(session()->get(SessionTrackingService::PASSWORD_KEY))->toHaveKey('web');
});

it('keeps only an HMAC of the password hash in the session', function () {
    $user = pwUser();
    pwSignIn($user);

    $stored = session()->get(SessionTrackingService::PASSWORD_KEY)['web'] ?? null;

    expect($stored)->toBeString()
        ->and($stored)->not->toBe($user->password)
        ->and(json_encode(session()->all()))->not->toContain($user->password);
});

it('refuses a remember-me cookie created before the password changed', function () {
    Route::get('/whoami', fn () => Auth::check() ? 'user' : 'guest')->middleware('web');
    $user = pwUser();
    $guard = Auth::guard('web');
    $cookie = $user->id . '|token-held-by-a-remembered-device|' . pwCookieHash($guard, $user->password);

    // Control: before the change the cookie signs the browser in.
    $this->withCookie($guard->getRecallerName(), $cookie)->get('/whoami')->assertSeeText('user');

    Auth::forgetGuards();
    $this->flushSession();
    pwChangeElsewhere($user);

    $this->withCookie($guard->getRecallerName(), $cookie)->get('/whoami')->assertSeeText('guest');
});

it('leaves sessions alone when turned off, but still sends the alert', function () {
    config(['sentinel-log.sessions.end_on_password_change' => false]);
    $user = pwUser();
    pwSignIn($user);
    pwOtherDevice($user);

    expect(pwRequest(fn () => pwChangeOwn()))->toBe('ok')
        ->and(app(SessionTrackingService::class)->isRevoked('other-device'))->toBeFalse();

    pwChangeElsewhere($user);
    pwNextRequest();
    expect(pwRequest())->toBe('ok');

    Notification::assertSentTo($user, PasswordChangedAlert::class);
});

it('does not send the alert when it is turned off', function () {
    config(['sentinel-log.notifications.password_changed.enabled' => false]);
    $user = pwUser();
    pwSignIn($user);

    pwRequest(fn () => pwChangeOwn());

    Notification::assertNotSentTo($user, PasswordChangedAlert::class);
});

it('keeps sessions signed in when the app key is rotated with APP_PREVIOUS_KEYS', function () {
    $user = pwUser();
    pwSignIn($user);
    pwRequest();

    $oldKey = config('app.key');
    config([
        'app.key'           => 'base64:' . base64_encode(str_repeat('n', 32)),
        'app.previous_keys' => [$oldKey],
    ]);
    pwNextRequest();

    expect(pwRequest())->toBe('ok')
        ->and(session(SessionTrackingService::PASSWORD_KEY)['web'])->toBe(app(SessionTrackingService::class)->passwordFingerprint($user));

    Notification::assertNothingSent();
});

it('still signs out a session on the old password after the app key is rotated', function () {
    $user = pwUser();
    pwSignIn($user);
    pwRequest();

    $oldKey = config('app.key');
    config([
        'app.key'           => 'base64:' . base64_encode(str_repeat('n', 32)),
        'app.previous_keys' => [$oldKey],
    ]);
    pwChangeElsewhere($user);
    pwNextRequest();

    expect(pwRequest())->toBe('logged-out');
});

it('does not report a password change when the user logs out other devices with Laravel', function () {
    Event::fake([PasswordChanged::class]);
    $user = pwUser();
    pwSignIn($user);
    pwRequest();
    pwOtherDevice($user);

    // Jetstream's "Log Out Other Browser Sessions" calls this. It re-hashes
    // the same password, which changes the stored hash.
    expect(pwRequest(fn () => Auth::logoutOtherDevices('password')))->toBe('ok');

    Notification::assertNothingSent();
    Event::assertNotDispatched(PasswordChanged::class);
    expect(AuthenticationLog::where('event_name', 'password_changed')->exists())->toBeFalse()
        ->and(SentinelSession::where('session_id', 'other-device')->exists())->toBeFalse();

    // And this browser carries on.
    pwNextRequest();
    expect(pwRequest())->toBe('ok');
});
