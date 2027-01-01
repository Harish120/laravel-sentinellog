<?php

declare(strict_types=1);

use Harryes\SentinelLog\Middleware\TrackSessionActivity;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Services\LocationVerificationService;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

beforeEach(function () {
    config([
        'sentinel-log.sessions.enabled'        => true,
        'sentinel-log.sessions.max_active'     => 2,
        'sentinel-log.sessions.touch_interval' => 60,
        'session.lifetime'                     => 120,
    ]);
});

/**
 * Mimic Breeze / Fortify: log in, then regenerate the session ID afterwards.
 */
function loginLikeBreeze(mixed $user): void
{
    Auth::login($user);
    session()->regenerate();
}

/**
 * Run the activity middleware against the current session.
 */
function runActivityMiddleware(): string
{
    $request = Request::create('/dashboard');
    $request->setLaravelSession(app('session.store'));

    return (string) app(TrackSessionActivity::class)
        ->handle($request, fn () => response('ok'))
        ->getContent();
}

it('removes the tracked record on logout even after the session ID was regenerated', function () {
    $user = makeUser();

    loginLikeBreeze($user);
    expect(SentinelSession::count())->toBe(1);

    Auth::logout();

    expect(SentinelSession::count())->toBe(0);
});

it('never permanently locks a user out through repeated login and logout cycles', function () {
    $user = makeUser();

    foreach (range(1, 6) as $i) {
        loginLikeBreeze($user);
        expect(Auth::check())->toBeTrue();
        Auth::logout();
    }

    expect(SentinelSession::count())->toBe(0);
});

it('does not count expired sessions toward max_active', function () {
    config(['sentinel-log.sessions.max_active' => 1]);
    $user = makeUser();

    // A session from a closed browser that never logged out.
    SentinelSession::create([
        'authenticatable_id'   => $user->id,
        'authenticatable_type' => get_class($user),
        'session_id'           => 'abandoned-session',
        'last_activity'        => now()->subHours(3),
    ]);

    Auth::login($user);

    expect(Auth::check())->toBeTrue();
});

it('still enforces max_active for sessions that are genuinely active', function () {
    config(['sentinel-log.sessions.max_active' => 1]);
    $user = makeUser();

    SentinelSession::create([
        'authenticatable_id'   => $user->id,
        'authenticatable_type' => get_class($user),
        'session_id'           => 'other-browser',
        'last_activity'        => now()->subMinutes(5),
    ]);

    expect(fn () => Auth::login($user))
        ->toThrow(\Symfony\Component\HttpKernel\Exception\HttpException::class);
});

it('replaces the earlier record when the same browser logs in again', function () {
    $user = makeUser();

    loginLikeBreeze($user);
    loginLikeBreeze($user);

    expect(SentinelSession::where('authenticatable_id', $user->id)->count())->toBe(1);
});

it('logs out a revoked session on its next request', function () {
    $user = makeUser();
    loginLikeBreeze($user);

    $trackingId = app(SessionTrackingService::class)->currentTrackingId();
    app(SessionTrackingService::class)->revoke($trackingId);

    expect(fn () => runActivityMiddleware())->toThrow(AuthenticationException::class)
        ->and(Auth::check())->toBeFalse();
});

it('makes "deny this login" log the attacker out even with the file session driver', function () {
    config(['session.driver' => 'file']);
    $user = makeUser();
    loginLikeBreeze($user);

    $verification = app(LocationVerificationService::class)->create(
        user: $user,
        ip: '1.2.3.4',
        location: [],
        deviceInfo: [],
        userAgent: 'Pest',
        sessionId: app(SessionTrackingService::class)->currentTrackingId(),
    );

    app(LocationVerificationService::class)->deny((string) $verification->plainToken());

    expect(SentinelSession::count())->toBe(0)
        ->and(fn () => runActivityMiddleware())->toThrow(AuthenticationException::class)
        ->and(Auth::check())->toBeFalse();
});

it('logs out a session whose tracking record has disappeared', function () {
    $user = makeUser();
    loginLikeBreeze($user);
    SentinelSession::query()->delete();
    session()->put(SessionTrackingService::TOUCHED_KEY, 0);

    expect(fn () => runActivityMiddleware())->toThrow(AuthenticationException::class);
});

it('refreshes last_activity no more than once per touch interval', function () {
    $user = makeUser();
    loginLikeBreeze($user);
    $record = SentinelSession::first();

    $this->travel(30)->seconds();
    runActivityMiddleware();
    expect($record->fresh()->last_activity->equalTo($record->last_activity))->toBeTrue();

    $this->travel(31)->seconds();
    expect(runActivityMiddleware())->toBe('ok')
        ->and($record->fresh()->last_activity->greaterThan($record->last_activity))->toBeTrue();
});

it('lets guests and untracked sessions through untouched', function () {
    expect(runActivityMiddleware())->toBe('ok');
});

it('prunes only records idle longer than the session lifetime', function () {
    $user = makeUser();

    foreach (['stale' => now()->subHours(3), 'fresh' => now()] as $id => $lastActivity) {
        SentinelSession::create([
            'authenticatable_id'   => $user->id,
            'authenticatable_type' => get_class($user),
            'session_id'           => $id,
            'last_activity'        => $lastActivity,
        ]);
    }

    expect(app(SessionTrackingService::class)->pruneStale())->toBe(1)
        ->and(SentinelSession::pluck('session_id')->all())->toBe(['fresh']);
});

it('adds the activity middleware to the web group', function () {
    expect(app('router')->getMiddlewareGroups()['web'] ?? [])->toContain(TrackSessionActivity::class);
});

it('keeps the activity middleware when another package changes the middleware after boot', function () {
    // Sanctum does this while booting. The HTTP kernel then copies its own
    // groups over the router's, dropping anything added to the router only.
    app(\Illuminate\Contracts\Http\Kernel::class)->prependToMiddlewarePriority('Some\\Other\\Middleware');

    expect(app('router')->getMiddlewareGroups()['web'] ?? [])->toContain(TrackSessionActivity::class)
        ->and(app('router')->getMiddlewareGroups()['api'] ?? [])->toContain(TrackSessionActivity::class);
});

it('has no session limit by default', function (mixed $limit) {
    config(['sentinel-log.sessions.max_active' => $limit]);
    $user = makeUser();

    foreach (range(1, 8) as $i) {
        SentinelSession::create([
            'authenticatable_id'   => $user->id,
            'authenticatable_type' => get_class($user),
            'session_id'           => "browser-{$i}",
            'last_activity'        => now()->subMinutes(5),
        ]);
    }

    Auth::login($user);

    expect(Auth::check())->toBeTrue()
        ->and(SentinelSession::where('authenticatable_id', $user->id)->count())->toBe(9);
})->with(['null' => [null], 'zero' => [0]]);

it('ships with no session limit', function () {
    $config = require __DIR__ . '/../../config/sentinel-log.php';

    expect($config['sessions']['max_active'])->toBeNull();
});
