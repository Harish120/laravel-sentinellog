<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\LocationVerification;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Services\LocationVerificationService;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Harryes\SentinelLog\Support\SessionReference;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Str;
use Tests\Fixtures\User;

/*
 * Signing a device out must also end its "remember me" cookie. Otherwise the
 * device deletes its session cookie and the remember-me cookie signs it
 * straight back in with a fresh session.
 */

beforeEach(function () {
    Http::fake();
    config(['sentinel-log.sessions.enabled' => true]);
});

function rememberedUser(): User
{
    $user = makeUser();
    $user->forceFill(['remember_token' => 'token-held-by-a-remembered-device'])->save();

    return $user;
}

function otherDeviceSession(User $user, string $id = 'other-device'): SentinelSession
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

function rememberCookieStillWorks(User $user): bool
{
    return Auth::guard('web')->getProvider()->retrieveByToken($user->id, 'token-held-by-a-remembered-device') !== null;
}

it('ends remember-me cookies when signing out other devices', function () {
    $user = rememberedUser();
    Auth::login($user);
    otherDeviceSession($user);

    expect(app(SessionTrackingService::class)->revokeOtherSessions($user))->toBe(1)
        ->and(rememberCookieStillWorks($user))->toBeFalse()
        ->and(Auth::check())->toBeTrue(); // this browser's session carries on
});

it('ends remember-me cookies when signing out one device', function () {
    $user = rememberedUser();
    Auth::login($user);
    otherDeviceSession($user);

    expect(app(SessionTrackingService::class)->revokeSession($user, SessionReference::for('other-device')))->toBeTrue()
        ->and(rememberCookieStillWorks($user))->toBeFalse();
});

it('leaves remember-me alone when nothing was signed out', function () {
    $user = rememberedUser();
    Auth::login($user);

    expect(app(SessionTrackingService::class)->revokeSession($user, 'not-a-reference'))->toBeFalse()
        ->and(rememberCookieStillWorks($user))->toBeTrue();
});

it('ends remember-me cookies when the user denies a login from the location email', function () {
    $user = rememberedUser();

    LocationVerification::create([
        'authenticatable_type' => $user::class,
        'authenticatable_id'   => $user->id,
        'token'                => hash('sha256', $link = Str::random(64)),
        'session_id'           => 'attacker-session',
        'ip_address'           => '203.0.113.5',
        'expires_at'           => now()->addMinutes(30),
    ]);

    expect(app(LocationVerificationService::class)->deny($link))->not->toBeNull()
        ->and(rememberCookieStillWorks($user))->toBeFalse();
});

it('does not touch users who never used remember me', function () {
    $user = makeUser();
    Auth::login($user);
    otherDeviceSession($user);
    $updatedAt = $user->fresh()->updated_at;

    $this->travel(5)->minutes();
    app(SessionTrackingService::class)->revokeOtherSessions($user);

    expect($user->fresh()->remember_token)->toBeNull()
        ->and($user->fresh()->updated_at->equalTo($updatedAt))->toBeTrue();
});
