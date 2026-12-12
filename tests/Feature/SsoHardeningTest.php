<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\SsoToken;
use Harryes\SentinelLog\Services\SsoAuthenticationService;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;

beforeEach(function () {
    config([
        'sentinel-log.sso.enabled'           => true,
        'sentinel-log.sso.token_ttl_minutes' => 5,
    ]);
});

function sso(): SsoAuthenticationService
{
    return app(SsoAuthenticationService::class);
}

it('stores only a hash of the token', function () {
    $token = sso()->generateToken(makeUser(), 'client');

    expect(SsoToken::first()->token)->toBe(hash('sha256', $token))
        ->and(SsoToken::where('token', $token)->exists())->toBeFalse();
});

it('does not accept the stored hash as a token', function () {
    sso()->generateToken(makeUser(), 'client');
    $storedHash = SsoToken::first()->token;

    expect(sso()->validateToken($storedHash, 'client'))->toBeNull();
});

it('lets only one of two concurrent requests use the same token', function () {
    $user  = makeUser();
    $token = sso()->generateToken($user, 'client');

    // As soon as validateToken() has read the token row, a competing request
    // consumes it, exactly the window the old find-then-delete code left open.
    $raced = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$raced) {
        if (! $raced && str_starts_with($query->sql, 'select') && str_contains($query->sql, 'sentinel_sso_tokens')) {
            $raced = true;
            DB::table('sentinel_sso_tokens')->delete();
        }
    });

    expect(sso()->validateToken($token, 'client'))->toBeNull();
});

it('expires tokens after five minutes by default', function () {
    $token = sso()->generateToken(makeUser(), 'client');

    $this->travel(6)->minutes();

    expect(sso()->validateToken($token, 'client'))->toBeNull();
});

it('still honours a legacy token_lifetime in hours from an older published config', function () {
    config(['sentinel-log.sso.token_ttl_minutes' => null, 'sentinel-log.sso.token_lifetime' => 2]);

    sso()->generateToken(makeUser(), 'client');

    // A window rather than an exact minute count: the DB drops microseconds,
    // and Carbon 2 (Laravel 10) truncates diffInMinutes() where Carbon 3 doesn't.
    $expiresAt = SsoToken::first()->expires_at;

    expect($expiresAt->greaterThan(now()->addMinutes(119)))->toBeTrue()
        ->and($expiresAt->lessThanOrEqualTo(now()->addMinutes(120)))->toBeTrue();
});

it('logs the user in and records an sso_login event', function () {
    $user  = makeUser();
    $token = sso()->generateToken($user, 'client');

    $loggedIn = sso()->login($token, 'client');

    expect($loggedIn?->getAuthIdentifier())->toBe($user->id)
        ->and(Auth::id())->toBe($user->id)
        ->and(AuthenticationLog::where('event_name', 'sso_login')->where('authenticatable_id', $user->id)->exists())->toBeTrue()
        ->and(SsoToken::count())->toBe(0);
});

it('does not log anyone in with an invalid token', function () {
    expect(sso()->login('not-a-real-token', 'client'))->toBeNull()
        ->and(Auth::check())->toBeFalse();
});

it('does not consume an sso_token that merely appears on an unrelated login request', function () {
    $victim   = makeUser(['email' => 'victim@example.com']);
    $attacker = makeUser(['email' => 'attacker@example.com']);
    $token    = sso()->generateToken($victim, 'default_client');

    // The attacker appends the victim's token to their own login form (POST body).
    request()->setMethod('POST');
    request()->request->set('sso_token', $token);
    Auth::login($attacker);

    expect(SsoToken::count())->toBe(1)
        ->and(AuthenticationLog::where('event_name', 'sso_login')->exists())->toBeFalse();
});

it('does not record a normal password login as an SSO login', function () {
    Auth::login(makeUser());

    expect(AuthenticationLog::where('event_name', 'sso_login')->exists())->toBeFalse()
        ->and(AuthenticationLog::where('event_name', 'login')->exists())->toBeTrue();
});

it('prunes expired tokens only', function () {
    $user = makeUser();
    sso()->generateToken($user, 'client');
    $this->travel(10)->minutes();
    sso()->generateToken($user, 'client');

    expect(sso()->pruneExpired())->toBe(1)
        ->and(SsoToken::count())->toBe(1);
});
