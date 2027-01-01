<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\LocationVerification;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Services\LocationVerificationService;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
use Harryes\SentinelLog\Support\SessionReference;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

beforeEach(function () {
    config(['app.key' => 'base64:' . base64_encode(str_repeat('k', 32))]);
});

function shMigration(): object
{
    return require __DIR__ . '/../../database/migrations/2027_01_02_000001_hash_stored_session_ids.php';
}

it('stores a keyed hash of the session ID, never the ID itself', function () {
    $user = makeUser(['two_factor_secret' => app(TwoFactorAuthenticationService::class)->generateSecret(), 'two_factor_enabled_at' => now()]);

    Auth::login($user);
    $raw = session()->getId(); // Auth::login() gives the session a new ID
    app(TwoFactorAuthenticationService::class)->attempt($user, '000000');
    Auth::logout();

    $hash = SessionReference::trackingId($raw);
    $stored = AuthenticationLog::pluck('session_id')->filter()->unique()->values()->all();

    expect($hash)->toMatch('/\A[0-9a-f]{64}\z/')
        ->and($stored)->toBe([$hash])
        ->and(AuthenticationLog::pluck('event_name')->all())->toContain('login', '2fa_failed', 'logout');
});

it('keeps only the hash in sessions and session data', function () {
    Auth::login(makeUser());
    $raw = session()->getId();

    $hash = SessionReference::trackingId($raw);

    expect(SentinelSession::pluck('session_id')->all())->toBe([$hash])
        ->and(session(SessionTrackingService::TRACKED_KEY))->toBe(['web' => $hash])
        ->and(app(SessionTrackingService::class)->currentTrackingId())->toBe($hash);
});

it('gives different hashes under different app keys', function () {
    $a = SessionReference::trackingId('same-session-id');
    config(['app.key' => 'base64:' . base64_encode(str_repeat('z', 32))]);

    expect(SessionReference::trackingId('same-session-id'))->not->toBe($a);
});

it('adopts a login tracked under its raw ID before the upgrade', function () {
    $raw = Str::random(40);
    session()->put(SessionTrackingService::TRACKED_KEY, ['web' => $raw]);
    $sessions = app(SessionTrackingService::class);

    expect($sessions->trackedLogins())->toBe(['web' => SessionReference::trackingId($raw)])
        ->and(session(SessionTrackingService::TRACKED_KEY))->toBe(['web' => SessionReference::trackingId($raw)]);
});

it('keeps a revocation made before the upgrade', function () {
    $raw = Str::random(40);
    Cache::put('sentinel_session_revoked_' . hash('sha256', $raw), true, 600);
    session()->put(SessionTrackingService::TRACKED_KEY, ['web' => $raw]);
    $sessions = app(SessionTrackingService::class);

    expect($sessions->isRevoked((string) $sessions->currentTrackingId()))->toBeTrue();
});

it('signs out a session named by its raw ID in a link sent before the upgrade', function () {
    $raw = Str::random(40);
    $sessions = app(SessionTrackingService::class);

    $sessions->revoke($raw);

    expect($sessions->isRevoked(SessionReference::trackingId($raw)))->toBeTrue();
});

it('hashes stored session IDs when migrating, once', function () {
    $user = makeUser();
    $raw = Str::random(40);
    $hash = SessionReference::trackingId($raw);

    AuthenticationLog::create(['authenticatable_id' => $user->id, 'authenticatable_type' => $user::class, 'session_id' => $raw, 'event_name' => 'login', 'event_at' => now()]);
    AuthenticationLog::create(['authenticatable_id' => $user->id, 'authenticatable_type' => $user::class, 'session_id' => $hash, 'event_name' => 'logout', 'event_at' => now()]);
    AuthenticationLog::create(['authenticatable_id' => $user->id, 'authenticatable_type' => $user::class, 'session_id' => null, 'event_name' => 'failed', 'event_at' => now()]);
    SentinelSession::create(['authenticatable_id' => $user->id, 'authenticatable_type' => $user::class, 'session_id' => $raw, 'last_activity' => now()]);
    DB::table('location_verifications')->insert([
        'authenticatable_id' => $user->id, 'authenticatable_type' => $user::class, 'token' => hash('sha256', 't'),
        'ip_address' => '1.2.3.4', 'session_id' => $raw, 'expires_at' => now()->addHour(),
        'created_at' => now(), 'updated_at' => now(),
    ]);

    shMigration()->up();
    shMigration()->up();

    expect(AuthenticationLog::orderBy('id')->pluck('session_id')->all())->toBe([$hash, $hash, null])
        ->and(SentinelSession::pluck('session_id')->all())->toBe([$hash])
        ->and(LocationVerification::pluck('session_id')->all())->toBe([$hash]);
});

it('keeps deny links working for a day', function () {
    $this->freezeSecond();
    $service = app(LocationVerificationService::class);
    $make = fn () => $service->create(makeUser(['email' => Str::random(8) . '@example.com']), '1.2.3.4', ['city' => 'Paris', 'country' => 'France'], [], 'Pest', null);

    $early = $make();
    $late = $make();

    $this->travel(23)->hours();
    expect($service->deny((string) $early->plainToken()))->not->toBeNull();

    $this->travel(2)->hours();
    expect($service->deny((string) $late->plainToken()))->toBeNull();
});
