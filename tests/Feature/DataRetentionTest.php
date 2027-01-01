<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\BlockedIp;
use Harryes\SentinelLog\Models\LocationVerification;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Models\SsoToken;
use Harryes\SentinelLog\Services\DeviceFingerprintService;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Symfony\Component\HttpKernel\Exception\HttpException;

beforeEach(function () {
    config([
        'sentinel-log.brute_force.enabled'      => true,
        'sentinel-log.brute_force.threshold'    => 3,
        'sentinel-log.brute_force.ip_threshold' => 10,
        'sentinel-log.brute_force.allowlist'    => [],
        'sentinel-log.prune.enabled'            => true,
        'sentinel-log.prune.days'               => 30,
    ]);
});

function failLogin(string $email): ?int
{
    try {
        Auth::attempt(['email' => $email, 'password' => 'wrong']);
    } catch (HttpException $e) {
        return $e->getStatusCode();
    }

    return null;
}

function failedRows(): int
{
    return AuthenticationLog::where('event_name', 'failed')->count();
}

// --- The device token is stored hashed ----------------------------------

it('stores only a hash of the device token in logs and session records', function () {
    $token = Str::random(64);
    app('request')->cookies->set('sentinel_device_token', $token);

    Auth::login(makeUser());

    $stored = DB::table('authentication_logs')->pluck('device_info')
        ->merge(DB::table('sentinel_sessions')->pluck('device_info'))
        ->implode(' ');

    expect($stored)->not->toContain($token)
        ->and(AuthenticationLog::first()->device_info['token'])->toBe(hash('sha256', $token))
        ->and(SentinelSession::first()->device_info['token'])->toBe(hash('sha256', $token));
});

it('recognises a known device whether its earlier logins stored the token hashed or raw', function (bool $legacyRow) {
    $user  = makeUser();
    $token = Str::random(64);

    AuthenticationLog::create([
        'authenticatable_id'   => $user->id,
        'authenticatable_type' => get_class($user),
        'event_name'           => 'login',
        'is_successful'        => true,
        'device_info'          => ['token' => $legacyRow ? $token : hash('sha256', $token)],
        'event_at'             => now()->subDay(),
    ]);

    $service = app(DeviceFingerprintService::class);

    expect($service->isNewDevice($user, $token))->toBeFalse()
        ->and($service->isNewDevice($user, Str::random(64)))->toBeTrue();
})->with(['hashed row' => false, 'row written before hashing' => true]);

// --- Attacker-controlled headers are bounded ---------------------------

it('caps the stored User-Agent and header fields', function () {
    $huge = 'Mozilla/5.0 ' . str_repeat('A', 9000);
    app('request')->headers->set('User-Agent', $huge);
    app('request')->headers->set('Accept-Language', str_repeat('en,', 3000));

    failLogin('nobody@example.com');

    $log = AuthenticationLog::where('event_name', 'failed')->firstOrFail();

    expect(mb_strlen((string) $log->user_agent))->toBe(DeviceFingerprintService::MAX_HEADER_LENGTH)
        ->and(mb_strlen((string) $log->device_info['browser']))->toBe(DeviceFingerprintService::MAX_HEADER_LENGTH)
        ->and(mb_strlen((string) $log->device_info['accept_language']))->toBe(DeviceFingerprintService::MAX_HEADER_LENGTH);
});

// --- A flood of failed attempts cannot grow the table without bound ----

it('stops logging attempts against an account once it is throttled', function () {
    makeUser(['email' => 'victim@example.com']);

    $statuses = array_map(fn () => failLogin('victim@example.com'), range(1, 8));

    // Recorded up to the threshold; everything after is refused unlogged.
    expect($statuses)->toBe([null, null, 429, 429, 429, 429, 429, 429])
        ->and(failedRows())->toBe(3);
});

it('stops logging attempts from a blocked IP', function () {
    foreach (range(1, 10) as $i) {
        failLogin("sprayed{$i}@example.com");
    }
    expect(BlockedIp::count())->toBe(1);
    $rowsWhenBlocked = failedRows();

    foreach (range(11, 15) as $i) {
        expect(failLogin("sprayed{$i}@example.com"))->toBe(403);
    }

    expect(failedRows())->toBe($rowsWhenBlocked);
});

it('still logs every attempt when brute-force protection is off', function () {
    config(['sentinel-log.brute_force.enabled' => false]);
    makeUser(['email' => 'victim@example.com']);

    foreach (range(1, 6) as $i) {
        failLogin('victim@example.com');
    }

    expect(failedRows())->toBe(6);
});

// --- prune.enabled is honoured by one pruning command -----------------

function seedPrunableRecords(): void
{
    $user = makeUser();
    $base = ['authenticatable_id' => $user->id, 'authenticatable_type' => get_class($user)];

    foreach ([40, 5] as $daysAgo) {
        AuthenticationLog::create($base + [
            'event_name' => 'login', 'is_successful' => true, 'event_at' => now()->subDays($daysAgo),
        ]);
    }

    // Answered long ago, answered recently, unanswered and expired, still pending.
    foreach ([
        ['created' => 40, 'verified_at' => now()->subDays(40), 'expires' => -1],
        ['created' => 5, 'verified_at' => now()->subDays(5), 'expires' => -1],
        ['created' => 2, 'verified_at' => null, 'expires' => -1],
        ['created' => 0, 'verified_at' => null, 'expires' => 30],
    ] as $row) {
        $record = LocationVerification::create($base + [
            'token'       => hash('sha256', Str::random(64)),
            'ip_address'  => '198.51.100.7',
            'verified_at' => $row['verified_at'],
            'expires_at'  => now()->addMinutes($row['expires']),
        ]);
        $record->forceFill(['created_at' => now()->subDays($row['created'])])->save();
    }

    BlockedIp::create(['ip_address' => '203.0.113.1', 'blocked_at' => now()->subDays(2), 'expires_at' => now()->subDay(), 'reason' => 'test']);
    SentinelSession::create($base + ['session_id' => 'stale', 'last_activity' => now()->subDays(2)]);
    SsoToken::create($base + ['token' => hash('sha256', 'x'), 'client_id' => 'default_client', 'expires_at' => now()->subMinute()]);
}

it('prunes old logs and expired records in one command', function () {
    seedPrunableRecords();

    $this->artisan('sentinel-log:prune')->assertSuccessful();

    expect(AuthenticationLog::count())->toBe(1)
        ->and(LocationVerification::count())->toBe(2) // recent answered + still pending
        ->and(BlockedIp::count())->toBe(0)
        ->and(SentinelSession::count())->toBe(0)
        ->and(SsoToken::count())->toBe(0);
});

it('keeps everything when pruning is disabled', function () {
    config(['sentinel-log.prune.enabled' => false]);
    seedPrunableRecords();

    $this->artisan('sentinel-log:prune')->assertSuccessful();

    expect(AuthenticationLog::count())->toBe(2)
        ->and(LocationVerification::count())->toBe(4)
        ->and(BlockedIp::count())->toBe(1)
        ->and(SentinelSession::count())->toBe(1)
        ->and(SsoToken::count())->toBe(1);
});

it('accepts a retention period on the command line', function () {
    seedPrunableRecords();

    $this->artisan('sentinel-log:prune', ['--days' => 3])->assertSuccessful();

    expect(AuthenticationLog::count())->toBe(0);
});

it('refuses a retention period below one day', function () {
    seedPrunableRecords();

    $this->artisan('sentinel-log:prune', ['--days' => 0])->assertFailed();

    expect(AuthenticationLog::count())->toBe(2);
});

it('refuses a mistyped retention period instead of falling back to the default', function (string $days) {
    // "--days=9O" (letter O) used to run with the configured 30 days and
    // delete logs the admin meant to keep.
    seedPrunableRecords();

    $this->artisan('sentinel-log:prune', ['--days' => $days])
        ->expectsOutputToContain('--days must be a whole number of days')
        ->assertFailed();

    expect(AuthenticationLog::count())->toBe(2)
        ->and(BlockedIp::count())->toBe(1);
})->with(['abc', '9O', '1.5', '', ' ']);

it('accepts a retention period with surrounding spaces', function () {
    seedPrunableRecords();

    $this->artisan('sentinel-log:prune', ['--days' => ' 3 '])->assertSuccessful();

    expect(AuthenticationLog::count())->toBe(0);
});
