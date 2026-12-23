<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\BlockedIp;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Notifications\SessionHijackingDetected;
use Harryes\SentinelLog\Services\SsoAuthenticationService;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Tests\Fixtures\User;

beforeEach(function () {
    Notification::fake();
    config([
        'app.key'                            => 'base64:' . base64_encode(random_bytes(32)),
        'auth.providers.users.model'         => User::class,
        'auth.guards.admin'                  => ['driver' => 'session', 'provider' => 'users'],
        'sentinel-log.brute_force.threshold' => 3,
        'sentinel-log.sso.enabled'           => true,
    ]);

    Route::middleware('web')->group(function () {
        Route::post('/guard-login/{guard}', fn (string $guard) => Auth::guard($guard)
            ->attempt(request()->only('email', 'password'), request()->boolean('remember'))
            ? response('in')
            : response('bad', 422));
        Route::post('/guard-sso/{guard}', fn (string $guard) => app(SsoAuthenticationService::class)
            ->login((string) request('token'), 'client', $guard) ? response('in') : response('bad', 422));
        Route::get('/guard-me/{guard}', fn (string $guard) => Auth::guard($guard)->user()->email ?? 'out');
    });
});

/**
 * Who the next request sees on a guard, judged only by what the session holds.
 */
function signedInAs(string $guard): string
{
    Auth::forgetGuards();

    return (string) test()->get("/guard-me/{$guard}")->getContent();
}

dataset('refusals', [
    'blocked IP' => [403, function (User $user) {
        BlockedIp::create(['ip_address' => '127.0.0.1', 'blocked_at' => now(), 'expires_at' => now()->addHour(), 'reason' => 'test']);
    }],
    'throttled account' => [429, function (User $user) {
        foreach (range(1, 3) as $i) {
            test()->post('/guard-login/admin', ['email' => $user->email, 'password' => 'wrong']);
        }
    }],
    'session limit' => [403, function (User $user) {
        config(['sentinel-log.sessions.max_active' => 1]);
        SentinelSession::create([
            'authenticatable_id' => $user->id, 'authenticatable_type' => $user::class,
            'session_id' => 'elsewhere', 'last_activity' => now(),
        ]);
    }],
    'geo-fence' => [403, function (User $user) {
        config(['sentinel-log.geo_fencing.enabled' => true, 'sentinel-log.geo_fencing.allowed_countries' => ['Canada']]);
    }],
]);

it('signs a refused login out of the guard it used', function (int $status, Closure $arrange) {
    $admin = makeUser(['email' => 'admin@example.com']);
    $arrange($admin);

    $this->post('/guard-login/admin', ['email' => 'admin@example.com', 'password' => 'password', 'remember' => 1])
        ->assertStatus($status);

    expect(signedInAs('admin'))->toBe('out');
})->with('refusals');

it('does not sign out another guard when a login is refused', function (int $status, Closure $arrange) {
    makeUser(['email' => 'visitor@example.com']);
    $admin = makeUser(['email' => 'admin@example.com']);
    $this->post('/guard-login/web', ['email' => 'visitor@example.com', 'password' => 'password'])->assertOk();
    $arrange($admin);

    $this->post('/guard-login/admin', ['email' => 'admin@example.com', 'password' => 'password'])->assertStatus($status);

    expect(signedInAs('admin'))->toBe('out')
        ->and(signedInAs('web'))->toBe('visitor@example.com');
})->with('refusals');

it('signs a refused SSO login out of the guard it used', function (Closure $arrange) {
    $admin = makeUser(['email' => 'admin@example.com']);
    $token = app(SsoAuthenticationService::class)->generateToken($admin, 'client');
    $arrange($admin);

    $this->post('/guard-sso/admin', ['token' => $token])->assertForbidden();

    expect(signedInAs('admin'))->toBe('out');
})->with([
    'session limit' => [function (User $user) {
        config(['sentinel-log.sessions.max_active' => 1]);
        SentinelSession::create([
            'authenticatable_id' => $user->id, 'authenticatable_type' => $user::class,
            'session_id' => 'elsewhere', 'last_activity' => now(),
        ]);
    }],
    'geo-fence' => [function (User $user) {
        config(['sentinel-log.geo_fencing.enabled' => true, 'sentinel-log.geo_fencing.allowed_countries' => ['Canada']]);
    }],
]);

it('does not leave an SSO login signed in when it could not be recorded', function () {
    $admin = makeUser(['email' => 'admin@example.com']);
    $token = app(SsoAuthenticationService::class)->generateToken($admin, 'client');
    AuthenticationLog::creating(fn () => throw new RuntimeException('log storage is down'));

    $this->post('/guard-sso/admin', ['token' => $token])->assertStatus(500);

    expect(signedInAs('admin'))->toBe('out')
        ->and(SentinelSession::count())->toBe(0);
});

it('does not flag a login next to another device\'s session on any guard', function (string $guard) {
    $user = makeUser(['email' => 'admin@example.com']);
    SentinelSession::create([
        'authenticatable_id' => $user->id, 'authenticatable_type' => $user::class, 'session_id' => 'elsewhere',
        'device_info' => ['hash' => 'another-device'], 'last_activity' => now(),
    ]);

    $this->post("/guard-login/{$guard}", ['email' => 'admin@example.com', 'password' => 'password'])->assertOk();

    // Being signed in on two devices is normal. Stolen cookies are caught by
    // device binding on later requests, not by comparing sessions at login.
    expect(AuthenticationLog::where('event_name', 'hijacking_detected')->count())->toBe(0)
        ->and(SentinelSession::where('authenticatable_id', $user->id)->count())->toBe(2);
    Notification::assertNotSentTo($user, SessionHijackingDetected::class);
})->with(['web', 'admin']);
