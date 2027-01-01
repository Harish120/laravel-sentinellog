<?php

declare(strict_types=1);

use Harryes\SentinelLog\Middleware\EnforceTwoFactorAuthentication;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use Tests\Fixtures\User;

beforeEach(function () {
    config([
        'sentinel-log.two_factor.max_attempts'  => 5,
        'sentinel-log.two_factor.decay_minutes' => 15,
        'sentinel-log.two_factor.verify_route'  => 'two-factor.verify',
    ]);

    Route::get('/two-factor/verify', fn () => 'challenge')->name('two-factor.verify');
    app('router')->getRoutes()->refreshNameLookups();
});

function makeTwoFactorUser(string $email): User
{
    return makeUser([
        'email'                 => $email,
        'two_factor_secret'     => app(TwoFactorAuthenticationService::class)->generateSecret(),
        'two_factor_enabled_at' => now(),
    ]);
}

/**
 * Run the 2FA middleware for the currently logged-in user and report whether
 * the request got through or was sent to the challenge.
 */
function passesTwoFactorMiddleware(): bool
{
    $request = Request::create('/dashboard');
    $request->setLaravelSession(app('session.store'));
    $request->setUserResolver(fn () => Auth::user());

    $response = app(EnforceTwoFactorAuthentication::class)
        ->handle($request, fn () => response('dashboard'));

    return $response->getContent() === 'dashboard';
}

function currentCode(User $user): string
{
    return app(TwoFactorAuthenticationService::class)->generateCode((string) $user->two_factor_secret);
}

it('does not carry a 2FA pass from one account over to another in the same session', function () {
    $attacker = makeTwoFactorUser('attacker@example.com');
    $victim   = makeTwoFactorUser('victim@example.com');
    $service  = app(TwoFactorAuthenticationService::class);

    // Attacker signs in to their own account and passes their own 2FA...
    Auth::login($attacker);
    expect($service->attempt($attacker, currentCode($attacker)))->toBeTrue()
        ->and(passesTwoFactorMiddleware())->toBeTrue();

    // ...then logs in as the victim with a stolen password, same session, no logout.
    Auth::login($victim);

    expect(passesTwoFactorMiddleware())->toBeFalse();
});

it('clears a legacy 2fa_verified flag on login', function () {
    $user = makeTwoFactorUser('user@example.com');

    session(['2fa_verified' => true]); // left over from an earlier login
    Auth::login($user);

    expect(session()->has('2fa_verified'))->toBeFalse()
        ->and(passesTwoFactorMiddleware())->toBeFalse();
});

it('still accepts a legacy flag set after login and binds it to the user', function () {
    $user = makeTwoFactorUser('user@example.com');

    Auth::login($user);
    session(['2fa_verified' => true]); // how apps following the old README mark success

    expect(passesTwoFactorMiddleware())->toBeTrue()
        ->and(session()->has('2fa_verified'))->toBeFalse()
        ->and(session(TwoFactorAuthenticationService::VERIFIED_KEY))->toBe(User::class . '|' . $user->id);
});

it('rejects a verification that belongs to a different user', function () {
    $user = makeTwoFactorUser('user@example.com');

    Auth::login($user);
    session([TwoFactorAuthenticationService::VERIFIED_KEY => User::class . '|999']);

    expect(passesTwoFactorMiddleware())->toBeFalse();
});

it('clears the verification on logout', function () {
    $user    = makeTwoFactorUser('user@example.com');
    $service = app(TwoFactorAuthenticationService::class);

    Auth::login($user);
    $service->attempt($user, currentCode($user));
    Auth::logout();

    expect(session()->has(TwoFactorAuthenticationService::VERIFIED_KEY))->toBeFalse();
});

it('resets the verification even when audit logging is disabled', function () {
    config(['sentinel-log.enabled' => false]);
    $user = makeTwoFactorUser('user@example.com');

    // Leftovers from another account's login in this browser.
    session([
        TwoFactorAuthenticationService::VERIFIED_KEY        => User::class . '|999',
        TwoFactorAuthenticationService::LEGACY_VERIFIED_KEY => true,
    ]);
    Auth::login($user);

    expect(session()->has(TwoFactorAuthenticationService::VERIFIED_KEY))->toBeFalse()
        ->and(session()->has(TwoFactorAuthenticationService::LEGACY_VERIFIED_KEY))->toBeFalse();
});

it('locks out after too many wrong codes and refuses even the correct one', function () {
    $user    = makeTwoFactorUser('user@example.com');
    $service = app(TwoFactorAuthenticationService::class);
    Auth::login($user);

    foreach (range(1, 5) as $i) {
        expect($service->attempt($user, '000000'))->toBeFalse();
    }

    expect($service->isLockedOut($user))->toBeTrue()
        ->and($service->secondsUntilUnlocked($user))->toBeGreaterThan(0)
        ->and($service->attempt($user, currentCode($user)))->toBeFalse()
        ->and($service->isVerified($user))->toBeFalse();
});

it('does not check more codes than allowed when guesses arrive in parallel', function () {
    $user = makeTwoFactorUser('user@example.com');
    Auth::login($user);

    // Stand-in for parallel requests: while one code is being checked, the
    // next guess starts, so all 20 begin before any of them has finished.
    $service = new class () extends TwoFactorAuthenticationService {
        public ?User $target = null;

        public int $started = 1;

        public int $codesChecked = 0;

        public function verifyCode(string $secret, string $code, int $window = 1): bool
        {
            $this->codesChecked++;

            if ($this->target !== null && $this->started < 20) {
                $this->started++;
                $this->attempt($this->target, $code);
            }

            return parent::verifyCode($secret, $code, $window);
        }
    };
    $service->target = $user;

    expect($service->attempt($user, 'not-a-code'))->toBeFalse()
        ->and($service->codesChecked)->toBe(5)
        ->and($service->isLockedOut($user))->toBeTrue();
});

it('accepts a correct code on the last allowed attempt', function () {
    $user    = makeTwoFactorUser('user@example.com');
    $service = app(TwoFactorAuthenticationService::class);
    Auth::login($user);

    foreach (range(1, 4) as $i) {
        $service->attempt($user, 'not-a-code');
    }

    expect($service->attempt($user, currentCode($user)))->toBeTrue()
        ->and($service->isLockedOut($user))->toBeFalse();
});

it('allows the user to try again once the lockout window has passed', function () {
    $user    = makeTwoFactorUser('user@example.com');
    $service = app(TwoFactorAuthenticationService::class);
    Auth::login($user);

    foreach (range(1, 5) as $i) {
        $service->attempt($user, '000000');
    }

    $this->travel(16)->minutes();

    expect($service->attempt($user, currentCode($user)))->toBeTrue();
});

it('keeps lockouts separate per user', function () {
    $alice   = makeTwoFactorUser('alice@example.com');
    $bob     = makeTwoFactorUser('bob@example.com');
    $service = app(TwoFactorAuthenticationService::class);

    foreach (range(1, 5) as $i) {
        $service->attempt($alice, '000000');
    }

    expect($service->isLockedOut($alice))->toBeTrue()
        ->and($service->isLockedOut($bob))->toBeFalse();
});

it('regenerates the session ID when 2FA succeeds', function () {
    $user    = makeTwoFactorUser('user@example.com');
    $service = app(TwoFactorAuthenticationService::class);
    Auth::login($user);

    $before = session()->getId();
    $service->attempt($user, currentCode($user));

    expect(session()->getId())->not->toBe($before);
});

it('writes failed, locked and verified 2FA attempts to the audit log', function () {
    config(['sentinel-log.two_factor.max_attempts' => 1]);
    $user    = makeTwoFactorUser('user@example.com');
    $service = app(TwoFactorAuthenticationService::class);
    Auth::login($user);

    $service->attempt($user, '000000');
    $service->attempt($user, '000000');
    $this->travel(16)->minutes();
    $service->attempt($user, currentCode($user));

    expect(AuthenticationLog::where('event_name', '2fa_failed')->count())->toBe(1)
        ->and(AuthenticationLog::where('event_name', '2fa_locked')->count())->toBe(1)
        ->and(AuthenticationLog::where('event_name', '2fa_verified')->where('is_successful', true)->count())->toBe(1);
});

it('accepts codes typed with spaces and rejects malformed codes', function () {
    $service = app(TwoFactorAuthenticationService::class);
    $secret  = $service->generateSecret();
    $code    = $service->generateCode($secret);

    expect($service->verifyCode($secret, substr($code, 0, 3) . ' ' . substr($code, 3)))->toBeTrue()
        ->and($service->verifyCode($secret, '12345'))->toBeFalse()
        ->and($service->verifyCode($secret, 'abcdef'))->toBeFalse();
});

it('refuses a code whose step was already consumed by a concurrent request', function () {
    $service = app(TwoFactorAuthenticationService::class);
    $secret  = $service->generateSecret();
    $step    = (int) floor(time() / 30);

    // Simulate a parallel request that consumed this step a moment earlier.
    cache()->put('sentinel_totp_used_' . hash('sha256', $secret) . "_{$step}", true, 90);

    expect($service->verifyCode($secret, $service->generateCode($secret, $step)))->toBeFalse();
});

it('keeps a verification made for the same user just before Auth::login()', function () {
    $user    = makeTwoFactorUser('user@example.com');
    $service = app(TwoFactorAuthenticationService::class);

    // Fortify-style: the challenge is passed before the user is actually logged in.
    expect($service->attempt($user, currentCode($user)))->toBeTrue();
    Auth::login($user);

    expect(passesTwoFactorMiddleware())->toBeTrue();
});

it('asks for 2FA again when a "remember me" cookie signs the user back in', function () {
    $user = makeTwoFactorUser('remembered@example.com');
    Auth::login($user, remember: true);
    app(TwoFactorAuthenticationService::class)->attempt($user, currentCode($user));
    expect(passesTwoFactorMiddleware())->toBeTrue();

    // The session ends (browser closed); the remember-me cookie remains.
    $recaller = $user->id . '|' . $user->fresh()->getRememberToken() . '|' . $user->getAuthPassword();
    session()->flush();
    session()->regenerate();
    Auth::forgetGuards();
    app('request')->cookies->set(Auth::guard()->getRecallerName(), $recaller);

    expect(Auth::check())->toBeTrue()
        ->and(Auth::viaRemember())->toBeTrue()
        ->and(passesTwoFactorMiddleware())->toBeFalse();
});
