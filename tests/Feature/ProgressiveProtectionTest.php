<?php

declare(strict_types=1);

use Harryes\SentinelLog\Events\AccountThrottled;
use Harryes\SentinelLog\Events\IpBlocked;
use Harryes\SentinelLog\Models\BlockedIp;
use Harryes\SentinelLog\Services\BruteForceProtectionService;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Symfony\Component\HttpKernel\Exception\HttpException;

beforeEach(function () {
    config([
        'sentinel-log.brute_force.enabled'           => true,
        'sentinel-log.brute_force.threshold'         => 3,
        'sentinel-log.brute_force.ip_threshold'      => 5,
        'sentinel-log.brute_force.window'            => 15,
        'sentinel-log.brute_force.block_minutes'     => 15,
        'sentinel-log.brute_force.block_duration'    => 24,
        'sentinel-log.brute_force.account_threshold' => 4,
        'sentinel-log.brute_force.account_lock_minutes' => 15,
        'sentinel-log.brute_force.allowlist'         => [],
    ]);
});

function ppFrom(string $ip, ?string $deviceToken = null): void
{
    $request = app('request');
    $request->server->set('REMOTE_ADDR', $ip);
    $request->cookies->remove('sentinel_device_token');

    if ($deviceToken !== null) {
        $request->cookies->set('sentinel_device_token', $deviceToken);
    }

    Auth::forgetGuards();
}

/** The status an attempt aborted with, or null when it wasn't refused. */
function ppAttempt(string $email, string $password): ?int
{
    try {
        Auth::attempt(['email' => $email, 'password' => $password]);
    } catch (HttpException $e) {
        return $e->getStatusCode();
    }

    return null;
}

/** Spray junk usernames from one IP until it is blocked; returns that block. */
function ppSprayUntilBlocked(string $ip): BlockedIp
{
    ppFrom($ip);

    foreach (range(1, 5) as $i) {
        ppAttempt('spray' . Str::random(8) . '@example.com', 'wrong');
    }

    return BlockedIp::where('ip_address', $ip)->firstOrFail();
}

/**
 * One failed attempt per IP, so the per-IP throttle never kicks in.
 *
 * @return list<int|null>
 */
function ppFailFromManyIps(string $email, int $count, int $offset = 0): array
{
    $statuses = [];

    foreach (range(1, $count) as $i) {
        ppFrom('198.51.100.' . ($i + $offset));
        $statuses[] = ppAttempt($email, 'wrong');
    }

    return $statuses;
}

// --- Progressive IP blocks ----------------------------------------------

it('blocks an IP for block_minutes the first time', function () {
    $this->freezeSecond();

    $block = ppSprayUntilBlocked('203.0.113.9');

    expect($block->expires_at->equalTo(now()->addMinutes(15)))->toBeTrue();
});

it('doubles the block each time the IP is blocked again', function () {
    $this->freezeSecond();

    $lengths = [];

    foreach (range(1, 3) as $round) {
        $block = ppSprayUntilBlocked('203.0.113.9');
        $lengths[] = (int) now()->diffInMinutes($block->expires_at);
        $this->travelTo($block->expires_at->copy()->addSecond());
    }

    expect($lengths)->toBe([15, 30, 60]);
});

it('never blocks for longer than block_duration hours', function () {
    config(['sentinel-log.brute_force.block_duration' => 1]);
    $this->freezeSecond();

    $lengths = [];

    foreach (range(1, 4) as $round) {
        $block = ppSprayUntilBlocked('203.0.113.9');
        $lengths[] = (int) now()->diffInMinutes($block->expires_at);
        $this->travelTo($block->expires_at->copy()->addSecond());
    }

    expect($lengths)->toBe([15, 30, 60, 60]);
});

it('starts again from block_minutes once the IP has behaved for block_duration hours', function () {
    $this->freezeSecond();

    $first = ppSprayUntilBlocked('203.0.113.9');
    $this->travelTo($first->expires_at->copy()->addHours(24)->addMinute());

    $again = ppSprayUntilBlocked('203.0.113.9');

    expect((int) now()->diffInMinutes($again->expires_at))->toBe(15);
});

it('lets a shared IP back in once a short block ends', function () {
    $this->freezeSecond();
    makeUser(['email' => 'colleague@example.com']);

    $block = ppSprayUntilBlocked('203.0.113.9');
    $this->travelTo($block->expires_at->copy()->addSecond());

    ppFrom('203.0.113.9');

    expect(ppAttempt('colleague@example.com', 'password'))->toBeNull()
        ->and(Auth::check())->toBeTrue();
});

// --- Per-account limit across IPs ---------------------------------------

it('locks an account attacked from many IPs once account_threshold is reached', function () {
    Event::fake([AccountThrottled::class]);
    makeUser(['email' => 'victim@example.com']);

    expect(ppFailFromManyIps('victim@example.com', 4))->toBe([null, null, null, 429]);

    // A new IP with the right password is refused too.
    ppFrom('192.0.2.50');
    expect(ppAttempt('victim@example.com', 'password'))->toBe(429)
        ->and(Auth::check())->toBeFalse();

    Event::assertDispatchedTimes(AccountThrottled::class, 1);
    Event::assertDispatched(AccountThrottled::class, fn (AccountThrottled $e) => $e->acrossIps && $e->attempts === 4);
});

it('refuses a wrong password while locked with the same answer as a right one', function () {
    makeUser(['email' => 'victim@example.com']);
    ppFailFromManyIps('victim@example.com', 4);

    ppFrom('192.0.2.51');
    $wrong = ppAttempt('victim@example.com', 'wrong');
    ppFrom('192.0.2.52');
    $right = ppAttempt('victim@example.com', 'password');

    expect($wrong)->toBe(429)->and($right)->toBe(429);
});

it('lets the owner sign in from a browser they used before while the account is locked', function () {
    $token = Str::random(64);
    makeUser(['email' => 'victim@example.com']);

    ppFrom('192.0.2.10', $token);
    expect(ppAttempt('victim@example.com', 'password'))->toBeNull();
    Auth::logout();

    ppFailFromManyIps('victim@example.com', 4);

    ppFrom('192.0.2.99', $token);
    expect(ppAttempt('victim@example.com', 'password'))->toBeNull()
        ->and(Auth::check())->toBeTrue();
});

it('does not lock a known browser out for its own typos', function () {
    $token = Str::random(64);
    makeUser(['email' => 'victim@example.com']);

    ppFrom('192.0.2.10', $token);
    ppAttempt('victim@example.com', 'password');
    Auth::logout();

    ppFailFromManyIps('victim@example.com', 4);

    ppFrom('192.0.2.99', $token);
    expect(ppAttempt('victim@example.com', 'wrong'))->toBeNull()
        ->and(ppAttempt('victim@example.com', 'password'))->toBeNull();
});

it('unlocks after a minute, then locks for twice as long on each further failure', function () {
    $this->freezeSecond();
    $user = makeUser(['email' => 'victim@example.com']);
    $service = app(BruteForceProtectionService::class);

    ppFailFromManyIps('victim@example.com', 4);
    $key = (string) $service->accountKey($user);

    $locks = [];

    foreach (range(1, 6) as $round) {
        $seconds = $service->accountLockSeconds($key);
        $locks[] = $seconds;
        $this->travel($seconds + 1)->seconds();
        ppFailFromManyIps('victim@example.com', 1, 100 + $round);
    }

    expect($locks)->toBe([60, 120, 240, 480, 900, 900]);
});

it('lets the owner in from a new browser once the lock ends', function () {
    $this->freezeSecond();
    makeUser(['email' => 'victim@example.com']);

    ppFailFromManyIps('victim@example.com', 4);
    $this->travel(61)->seconds();

    ppFrom('192.0.2.77');

    expect(ppAttempt('victim@example.com', 'password'))->toBeNull()
        ->and(Auth::check())->toBeTrue();
});

it('locks unknown usernames attacked from many IPs too', function () {
    expect(ppFailFromManyIps('nobody@example.com', 5))->toBe([null, null, null, 429, 429]);
});

it('fires IpBlocked with the growing block', function () {
    Event::fake([IpBlocked::class]);
    $this->freezeSecond();

    ppSprayUntilBlocked('203.0.113.9');

    Event::assertDispatched(IpBlocked::class, fn (IpBlocked $e) => $e->block->expires_at->equalTo(now()->addMinutes(15)));
});
