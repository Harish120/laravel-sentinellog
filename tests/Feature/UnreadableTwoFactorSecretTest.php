<?php

declare(strict_types=1);

use Harryes\SentinelLog\Middleware\EnforceTwoFactorAuthentication;
use Harryes\SentinelLog\Services\TrustedDeviceService;
use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Encryption\Encrypter;
use Illuminate\Http\Request;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Tests\Fixtures\User;

/**
 * The README stores the 2FA secret with Laravel's "encrypted" cast. If the
 * APP_KEY changes without the old key kept in APP_PREVIOUS_KEYS, the secret
 * can't be decrypted any more. Signing in used to fail with a server error,
 * which also hid the recovery-code step that still works.
 */
class EncryptedSecretUser extends User
{
    protected $casts = [
        'two_factor_enabled_at' => 'datetime',
        'two_factor_secret'     => 'encrypted',
    ];
}

function useEncrypter(?Encrypter $encrypter): void
{
    Closure::bind(fn () => Model::$encrypter = $encrypter, null, Model::class)();
}

/**
 * A 2FA user whose secret was encrypted with a key the app no longer has.
 *
 * @return array{0: EncryptedSecretUser, 1: list<string>}
 */
function userWithLostSecretKey(): array
{
    $service = app(TwoFactorAuthenticationService::class);

    useEncrypter(new Encrypter(random_bytes(32), 'aes-256-cbc'));
    $user = EncryptedSecretUser::create([
        'name'                  => 'Lost Key',
        'email'                 => 'lost@example.com',
        'password'              => bcrypt('password'),
        'two_factor_secret'     => $service->generateSecret(),
        'two_factor_enabled_at' => now(),
    ]);
    $codes = $service->generateRecoveryCodes($user);

    // The key is rotated away; the app now uses its current APP_KEY only.
    useEncrypter(null);

    return [EncryptedSecretUser::findOrFail($user->id), $codes];
}

/**
 * Collect the warnings written to the real logger. Spying on the Log facade
 * would replace the whole log manager, and Laravel's own deprecation logging
 * (Log::channel('deprecations')) would then fail on older dependencies.
 *
 * @return ArrayObject<int, string>
 */
function captureWarnings(): ArrayObject
{
    /** @var ArrayObject<int, string> $warnings */
    $warnings = new ArrayObject();

    Event::listen(MessageLogged::class, function (MessageLogged $event) use ($warnings): void {
        if ($event->level === 'warning' && str_contains($event->message, 'SentinelLog:')) {
            $warnings[] = $event->message;
        }
    });

    return $warnings;
}

function reachesDashboard(): bool
{
    $request = Request::create('/dashboard');
    $request->setLaravelSession(app('session.store'));
    $request->setUserResolver(fn () => Auth::user());

    return app(EnforceTwoFactorAuthentication::class)
        ->handle($request, fn () => response('dashboard'))
        ->getContent() === 'dashboard';
}

beforeEach(function () {
    config([
        'app.key'                          => 'base64:' . base64_encode(random_bytes(32)),
        'sentinel-log.two_factor.verify_route' => 'two-factor.verify',
    ]);
    Route::get('/two-factor/verify', fn () => 'challenge')->name('two-factor.verify');
    app('router')->getRoutes()->refreshNameLookups();
});

afterEach(fn () => useEncrypter(null));

it('signs the user in and still asks for 2FA when the secret cannot be decrypted', function () {
    [$user] = userWithLostSecretKey();
    $warnings = captureWarnings();

    Auth::login($user);

    expect(Auth::check())->toBeTrue()
        ->and(app(TwoFactorAuthenticationService::class)->isSetup($user))->toBeTrue()
        ->and(reachesDashboard())->toBeFalse();

    expect($warnings)->toHaveCount(1)
        ->and($warnings[0])->toContain('APP_PREVIOUS_KEYS');
});

it('refuses authenticator codes for an unreadable secret without an error', function () {
    [$user] = userWithLostSecretKey();
    Auth::login($user);

    expect(app(TwoFactorAuthenticationService::class)->attempt($user, '123456'))->toBeFalse()
        ->and(reachesDashboard())->toBeFalse();
});

it('still lets the user in with a recovery code, so they can set up 2FA again', function () {
    [$user, $codes] = userWithLostSecretKey();
    Auth::login($user);

    expect(app(TwoFactorAuthenticationService::class)->attemptRecoveryCode($user, $codes[0]))->toBeTrue()
        ->and(reachesDashboard())->toBeTrue();
});

it('does not trust a device for an unreadable secret', function () {
    [$user, $codes] = userWithLostSecretKey();
    Auth::login($user);
    app(TwoFactorAuthenticationService::class)->attemptRecoveryCode($user, $codes[0]);

    expect(app(TrustedDeviceService::class)->trust($user))->toBeNull();
});

it('still counts wrong codes for an unreadable secret towards the lockout', function () {
    [$user, $codes] = userWithLostSecretKey();
    Auth::login($user);
    $service = app(TwoFactorAuthenticationService::class);

    foreach (range(1, (int) config('sentinel-log.two_factor.max_attempts', 5)) as $ignored) {
        $service->attempt($user, '000000');
    }

    expect($service->isLockedOut($user))->toBeTrue()
        ->and($service->attemptRecoveryCode($user, $codes[0]))->toBeFalse();
});

it('warns about an unreadable secret once an hour, not on every request', function () {
    [$user] = userWithLostSecretKey();
    $service = app(TwoFactorAuthenticationService::class);
    $warnings = captureWarnings();

    foreach (range(1, 5) as $ignored) {
        $service->isSetup($user);
    }

    expect($warnings)->toHaveCount(1);

    $this->travel(61)->minutes();
    $service->isSetup($user);

    expect($warnings)->toHaveCount(2);
});
