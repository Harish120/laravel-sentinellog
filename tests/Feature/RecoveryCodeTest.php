<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\RecoveryCode;
use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
use Illuminate\Support\Facades\Auth;
use Tests\Fixtures\User;

function recoveryUser(string $email = 'user@example.com'): User
{
    return makeUser([
        'email'                 => $email,
        'two_factor_secret'     => app(TwoFactorAuthenticationService::class)->generateSecret(),
        'two_factor_enabled_at' => now(),
    ]);
}

it('creates unique, readable codes and stores only their hashes', function () {
    $user  = recoveryUser();
    $codes = app(TwoFactorAuthenticationService::class)->generateRecoveryCodes($user);

    expect($codes)->toHaveCount(8)
        ->and(array_unique($codes))->toHaveCount(8)
        ->and($codes)->each->toMatch('/^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$/');

    $stored = RecoveryCode::pluck('code_hash')->all();

    expect($stored)->toHaveCount(8)
        ->and(array_intersect($stored, $codes))->toBe([])
        ->and($stored)->each->toMatch('/^[0-9a-f]{64}$/')
        ->and(RecoveryCode::first()?->toArray())->not->toHaveKey('code_hash');
});

it('passes 2FA with a recovery code, once', function () {
    $user    = recoveryUser();
    $service = app(TwoFactorAuthenticationService::class);
    $codes   = $service->generateRecoveryCodes($user);
    Auth::login($user);

    expect($service->attemptRecoveryCode($user, $codes[0]))->toBeTrue()
        ->and($service->isVerified($user))->toBeTrue()
        ->and($service->remainingRecoveryCodes($user))->toBe(7);

    $service->clearVerification();

    expect($service->attemptRecoveryCode($user, $codes[0]))->toBeFalse()
        ->and($service->isVerified($user))->toBeFalse()
        ->and($service->attemptRecoveryCode($user, $codes[1]))->toBeTrue();
});

it('accepts a code typed in lower case, with spaces or without dashes', function () {
    $user    = recoveryUser();
    $service = app(TwoFactorAuthenticationService::class);
    $codes   = $service->generateRecoveryCodes($user);

    expect($service->attemptRecoveryCode($user, ' ' . strtolower($codes[0]) . ' '))->toBeTrue()
        ->and($service->attemptRecoveryCode($user, str_replace('-', '', $codes[1])))->toBeTrue()
        ->and($service->attemptRecoveryCode($user, str_replace('-', ' ', $codes[2])))->toBeTrue();
});

it('refuses another user\'s code and leaves it unused', function () {
    $alice   = recoveryUser('alice@example.com');
    $bob     = recoveryUser('bob@example.com');
    $service = app(TwoFactorAuthenticationService::class);
    $codes   = $service->generateRecoveryCodes($alice);

    expect($service->attemptRecoveryCode($bob, $codes[0]))->toBeFalse()
        ->and($service->remainingRecoveryCodes($alice))->toBe(8)
        ->and($service->attemptRecoveryCode($alice, $codes[0]))->toBeTrue();
});

it('replaces old codes when new ones are generated, for that user only', function () {
    $alice   = recoveryUser('alice@example.com');
    $bob     = recoveryUser('bob@example.com');
    $service = app(TwoFactorAuthenticationService::class);
    $old     = $service->generateRecoveryCodes($alice);
    $service->generateRecoveryCodes($bob);
    $new     = $service->generateRecoveryCodes($alice);

    expect($service->attemptRecoveryCode($alice, $old[0]))->toBeFalse()
        ->and($service->attemptRecoveryCode($alice, $new[0]))->toBeTrue()
        ->and($service->remainingRecoveryCodes($bob))->toBe(8);
});

it('shares one guess limit between authenticator codes and recovery codes', function () {
    config(['sentinel-log.two_factor.max_attempts' => 5]);
    $user    = recoveryUser();
    $service = app(TwoFactorAuthenticationService::class);
    $codes   = $service->generateRecoveryCodes($user);

    foreach (range(1, 3) as $i) {
        $service->attempt($user, 'not-a-code');
    }
    foreach (range(1, 2) as $i) {
        $service->attemptRecoveryCode($user, 'AAAA-AAAA-AAAA-AAAA');
    }

    expect($service->isLockedOut($user))->toBeTrue()
        ->and($service->attemptRecoveryCode($user, $codes[0]))->toBeFalse()
        // Refused by the lockout, so the code must not have been used up.
        ->and($service->remainingRecoveryCodes($user))->toBe(8)
        ->and(AuthenticationLog::where('event_name', '2fa_failed')->count())->toBe(5)
        ->and(AuthenticationLog::where('event_name', '2fa_locked')->count())->toBe(1);
});

it('logs the use of a recovery code as its own event', function () {
    $user    = recoveryUser();
    $service = app(TwoFactorAuthenticationService::class);
    $codes   = $service->generateRecoveryCodes($user);

    $service->attemptRecoveryCode($user, $codes[0]);

    expect(AuthenticationLog::where('event_name', '2fa_recovery_code_used')->where('is_successful', true)->count())->toBe(1)
        ->and(AuthenticationLog::where('event_name', '2fa_verified')->count())->toBe(0);
});

it('does nothing for a user without 2FA, and can delete all codes', function () {
    $service = app(TwoFactorAuthenticationService::class);
    $user    = recoveryUser();
    $codes   = $service->generateRecoveryCodes($user);

    $user->update(['two_factor_secret' => null, 'two_factor_enabled_at' => null]);
    expect($service->attemptRecoveryCode($user, $codes[0]))->toBeFalse();

    $service->deleteRecoveryCodes($user);
    expect($service->remainingRecoveryCodes($user))->toBe(0);
});
