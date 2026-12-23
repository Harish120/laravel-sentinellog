<?php

declare(strict_types=1);

use Harryes\SentinelLog\Middleware\TrackSessionActivity;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Harryes\SentinelLog\Support\SessionReference;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;

beforeEach(function () {
    config([
        'sentinel-log.sessions.enabled'    => true,
        'sentinel-log.sessions.max_active' => 10,
        'session.lifetime'                 => 120,
    ]);
});

/**
 * A session the user opened earlier in another browser.
 */
function otherDevice(mixed $user, string $id, string $agent = 'Mozilla/5.0 (Macintosh) Firefox/140.0', int $idleMinutes = 5): SentinelSession
{
    return SentinelSession::create([
        'authenticatable_id'   => $user->getKey(),
        'authenticatable_type' => get_class($user),
        'session_id'           => $id,
        'ip_address'           => '198.51.100.7',
        'user_agent'           => $agent,
        'device_info'          => ['browser' => $agent, 'platform' => 'MacOS'],
        'location'             => ['city' => 'Paris', 'country' => 'France'],
        'last_activity'        => now()->subMinutes($idleMinutes),
    ]);
}

function nextRequestEndsLogin(): bool
{
    $request = Request::create('/dashboard');
    $request->setLaravelSession(app('session.store'));

    try {
        app(TrackSessionActivity::class)->handle($request, fn () => response('ok'));
    } catch (AuthenticationException) {
        return true;
    }

    return ! Auth::check();
}

it('lists the user\'s active sessions, newest first, marking the current one', function () {
    $user = makeUser();
    otherDevice($user, 'older', idleMinutes: 30);
    otherDevice($user, 'newer', idleMinutes: 2);
    otherDevice($user, 'expired', idleMinutes: 500);
    otherDevice(makeUser(['email' => 'someone@example.com']), 'not-mine');

    Auth::login($user);
    $sessions = app(SessionTrackingService::class)->activeSessions($user);

    expect($sessions)->toHaveCount(3)
        ->and($sessions->pluck('is_current')->all())->toBe([true, false, false])
        ->and($sessions[1]->reference)->toBe(SessionReference::for('newer'))
        ->and($sessions[2]->reference)->toBe(SessionReference::for('older'));
});

it('describes each session without exposing its session ID', function () {
    $user = makeUser();
    otherDevice($user, 'secret-session-id');
    Auth::login($user);

    $other = app(SessionTrackingService::class)->activeSessions($user)->firstWhere('is_current', false);
    $json  = json_encode($other);

    expect($other->device)->toBe('Firefox on MacOS')
        ->and($json)->not->toContain('secret-session-id')
        ->and($json)->toContain('"reference"')
        ->and($json)->toContain('"device":"Firefox on MacOS"')
        ->and($json)->toContain('"is_current":false');
});

it('signs out one of the user\'s other sessions', function () {
    $user    = makeUser();
    $service = app(SessionTrackingService::class);
    otherDevice($user, 'laptop');
    Auth::login($user);

    expect($service->revokeSession($user, SessionReference::for('laptop')))->toBeTrue()
        ->and($service->isRevoked('laptop'))->toBeTrue()
        ->and(SentinelSession::where('session_id', 'laptop')->exists())->toBeFalse()
        ->and(nextRequestEndsLogin())->toBeFalse();
});

it('refuses to sign out another user\'s session', function () {
    $user     = makeUser();
    $stranger = makeUser(['email' => 'stranger@example.com']);
    otherDevice($stranger, 'their-phone');

    expect(app(SessionTrackingService::class)->revokeSession($user, SessionReference::for('their-phone')))->toBeFalse()
        ->and(SentinelSession::where('session_id', 'their-phone')->exists())->toBeTrue();
});

it('returns false for an unknown reference', function () {
    expect(app(SessionTrackingService::class)->revokeSession(makeUser(), 'not-a-reference'))->toBeFalse();
});

it('signs out every other session and keeps the current one', function () {
    $user    = makeUser();
    $service = app(SessionTrackingService::class);
    otherDevice($user, 'laptop');
    otherDevice($user, 'phone');
    otherDevice(makeUser(['email' => 'someone@example.com']), 'not-mine');
    Auth::login($user);
    $current = $service->currentTrackingId();

    expect($service->revokeOtherSessions($user))->toBe(2)
        ->and($service->isRevoked('laptop'))->toBeTrue()
        ->and($service->isRevoked('phone'))->toBeTrue()
        ->and($service->isRevoked('not-mine'))->toBeFalse()
        ->and($service->isRevoked((string) $current))->toBeFalse()
        ->and($service->activeSessions($user)->pluck('is_current')->all())->toBe([true])
        ->and(nextRequestEndsLogin())->toBeFalse();
});

it('logs a session out on its next request once it has been signed out', function () {
    $user    = makeUser();
    $service = app(SessionTrackingService::class);
    Auth::login($user);
    $mine = $service->currentTrackingId();

    // Signed out from another device.
    $service->revokeSession($user, (string) SessionReference::for($mine));

    expect(nextRequestEndsLogin())->toBeTrue();
});
