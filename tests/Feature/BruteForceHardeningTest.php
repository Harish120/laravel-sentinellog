<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\BlockedIp;
use Harryes\SentinelLog\Services\BruteForceProtectionService;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpKernel\Exception\HttpException;

beforeEach(function () {
    config([
        'sentinel-log.brute_force.enabled'        => true,
        'sentinel-log.brute_force.threshold'      => 3,
        'sentinel-log.brute_force.ip_threshold'   => 10,
        'sentinel-log.brute_force.window'         => 15,
        'sentinel-log.brute_force.block_duration' => 24,
        'sentinel-log.brute_force.ipv6_prefix'    => 64,
        'sentinel-log.brute_force.allowlist'      => [],
    ]);
});

/**
 * Run a login attempt and return the HTTP status it aborted with, or null on success/plain failure.
 */
function attemptLogin(string $email, string $password): ?int
{
    try {
        Auth::attempt(['email' => $email, 'password' => $password]);
    } catch (HttpException $e) {
        return $e->getStatusCode();
    }

    return null;
}

it('throttles one account without affecting other users on the same IP', function () {
    makeUser(['email' => 'victim@example.com']);
    makeUser(['email' => 'colleague@example.com']);

    $statuses = array_map(fn () => attemptLogin('victim@example.com', 'wrong'), range(1, 3));

    expect($statuses)->toBe([null, null, 429]);

    // A colleague behind the same NAT can still sign in.
    expect(attemptLogin('colleague@example.com', 'password'))->toBeNull()
        ->and(Auth::check())->toBeTrue()
        ->and(BlockedIp::count())->toBe(0);
});

it('does not block a shared IP for junk usernames below the IP threshold', function () {
    foreach (range(1, 9) as $i) {
        attemptLogin("nobody{$i}@example.com", 'wrong');
    }

    expect(BlockedIp::count())->toBe(0)
        ->and(app(BruteForceProtectionService::class)->isIpBlocked('127.0.0.1'))->toBeFalse();
});

it('rejects the correct password once the account is throttled', function () {
    makeUser(['email' => 'victim@example.com']);

    foreach (range(1, 3) as $i) {
        attemptLogin('victim@example.com', 'wrong');
    }

    expect(attemptLogin('victim@example.com', 'password'))->toBe(429)
        ->and(Auth::check())->toBeFalse();
});

it('blocks the IP when failures across many accounts reach the IP threshold', function () {
    $statuses = array_map(fn ($i) => attemptLogin("spray{$i}@example.com", 'wrong'), range(1, 10));

    expect(end($statuses))->toBe(403)
        ->and(BlockedIp::where('ip_address', '127.0.0.1')->exists())->toBeTrue();
});

it('does not let a successful login reset the IP-wide spray counter', function () {
    $service = app(BruteForceProtectionService::class);
    makeUser(['email' => 'attacker-owned@example.com']);

    foreach (range(1, 4) as $i) {
        attemptLogin("spray{$i}@example.com", 'wrong');
    }

    attemptLogin('attacker-owned@example.com', 'password');

    expect(Auth::check())->toBeTrue()
        ->and($service->getAttempts('127.0.0.1'))->toBe(4);
});

it('clears only the account counter after a successful login', function () {
    $service = app(BruteForceProtectionService::class);
    $user = makeUser(['email' => 'user@example.com']);

    attemptLogin('user@example.com', 'wrong');
    expect($service->getAccountAttempts($service->accountKey($user), '127.0.0.1'))->toBe(1);

    attemptLogin('user@example.com', 'password');

    expect($service->getAccountAttempts($service->accountKey($user), '127.0.0.1'))->toBe(0)
        ->and($service->getAttempts('127.0.0.1'))->toBe(1);
});

it('derives the same account key for unknown users regardless of case and ignores passwords', function () {
    $service = app(BruteForceProtectionService::class);

    $a = $service->accountKey(null, ['email' => 'Someone@Example.com', 'password' => 'a']);
    $b = $service->accountKey(null, ['email' => ' someone@example.com', 'password' => 'b']);

    expect($a)->toBe($b)
        ->and($service->accountKey(null, ['password' => 'only']))->toBeNull();
});

it('groups IPv6 addresses by the configured prefix', function () {
    $service = app(BruteForceProtectionService::class);

    expect($service->networkKey('2001:db8:1:2:aaaa:bbbb:cccc:dddd'))->toBe('2001:db8:1:2::/64')
        ->and($service->networkKey('203.0.113.7'))->toBe('203.0.113.7')
        ->and($service->networkKey('::ffff:203.0.113.7'))->toBe('203.0.113.7');

    config(['sentinel-log.brute_force.ipv6_prefix' => 48]);
    expect($service->networkKey('2001:db8:1:2::1'))->toBe('2001:db8:1::/48');
});

it('treats a block on an IPv6 network as covering every address in it', function () {
    $service = app(BruteForceProtectionService::class);

    BlockedIp::create([
        'ip_address' => '2001:db8:1:2::/64',
        'blocked_at' => now(),
        'expires_at' => now()->addHour(),
    ]);

    expect($service->isIpBlocked('2001:db8:1:2:ffff::9'))->toBeTrue()
        ->and($service->isIpBlocked('2001:db8:1:3::9'))->toBeFalse();
});

it('never IP-blocks allowlisted addresses but still throttles accounts from them', function () {
    config([
        'sentinel-log.brute_force.allowlist'    => ['127.0.0.0/8'],
        'sentinel-log.brute_force.ip_threshold' => 2,
    ]);
    makeUser(['email' => 'victim@example.com']);

    BlockedIp::create(['ip_address' => '127.0.0.1', 'blocked_at' => now(), 'expires_at' => now()->addHour()]);

    $statuses = array_map(fn () => attemptLogin('victim@example.com', 'wrong'), range(1, 3));

    expect(app(BruteForceProtectionService::class)->isIpBlocked('127.0.0.1'))->toBeFalse()
        ->and($statuses)->toBe([null, null, 429]);
});

it('counts each attempt exactly once and throttles on the threshold', function () {
    $service = app(BruteForceProtectionService::class);
    $statuses = [];

    foreach (range(1, 3) as $i) {
        try {
            $service->checkBruteForce('user:test|1');
            $statuses[] = null;
        } catch (HttpException $e) {
            $statuses[] = $e->getStatusCode();
        }
    }

    expect($statuses)->toBe([null, null, 429])
        ->and($service->getAccountAttempts('user:test|1', '127.0.0.1'))->toBe(3)
        ->and($service->getAttempts('127.0.0.1'))->toBe(3);
});
