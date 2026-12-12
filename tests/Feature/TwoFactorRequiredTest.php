<?php

declare(strict_types=1);

use Illuminate\Foundation\Auth\User as PlainUser;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;

/**
 * A user model that does not implement TwoFactorAuthenticatable,
 * e.g. a second guard's model someone forgot to update.
 */
class UserWithoutTwoFactor extends PlainUser
{
    protected $table = 'users';

    protected $guarded = [];
}

beforeEach(function () {
    config([
        'app.key'                              => 'base64:' . base64_encode(random_bytes(32)), // the web group encrypts cookies
        'sentinel-log.two_factor.required'     => true,
        'sentinel-log.two_factor.setup_route'  => 'two-factor.setup',
        'sentinel-log.two_factor.verify_route' => 'two-factor.verify',
    ]);

    // The common setup: one middleware group around the whole app,
    // including the 2FA pages themselves.
    Route::middleware(['web', 'sentinel-log.2fa'])->group(function () {
        Route::get('/dashboard', fn () => 'dashboard');
        Route::get('/two-factor/setup', fn () => 'setup page')->name('two-factor.setup');
        Route::get('/two-factor/verify', fn () => 'verify page')->name('two-factor.verify');
        Route::post('/two-factor/verify', fn () => 'code checked')->name('two-factor.verify.store');
    });
    app('router')->getRoutes()->refreshNameLookups();
});

function plainUser(): UserWithoutTwoFactor
{
    makeUser(['email' => 'plain@example.com']);

    return UserWithoutTwoFactor::where('email', 'plain@example.com')->firstOrFail();
}

it('denies a user whose model cannot do 2FA when 2FA is required', function () {
    $logged = [];
    Event::listen(MessageLogged::class, function (MessageLogged $e) use (&$logged) {
        $logged[] = $e->message;
    });

    $this->actingAs(plainUser())->get('/dashboard')->assertForbidden();

    expect(implode("\n", $logged))->toContain('does not implement TwoFactorAuthenticatable');
});

it('lets that user through when 2FA is not required', function () {
    config(['sentinel-log.two_factor.required' => false]);

    $this->actingAs(plainUser())->get('/dashboard')->assertOk()->assertSee('dashboard');
});

it('leaves guests to the auth middleware', function () {
    $this->get('/dashboard')->assertOk();
});

it('sends a user without 2FA to setup, and lets them use the setup page', function () {
    $user = makeUser();

    $this->actingAs($user)->get('/dashboard')->assertRedirect(route('two-factor.setup'));
    $this->actingAs($user)->get('/two-factor/setup')->assertOk()->assertSee('setup page');
});

it('sends a user with 2FA to the challenge, and lets them view and submit it', function () {
    $user = makeUser([
        'two_factor_secret'     => 'JBSWY3DPEHPK3PXP',
        'two_factor_enabled_at' => now(),
    ]);

    $this->actingAs($user)->get('/dashboard')->assertRedirect(route('two-factor.verify'));
    $this->actingAs($user)->get('/two-factor/verify')->assertOk()->assertSee('verify page');
    $this->actingAs($user)->withoutMiddleware(\Illuminate\Foundation\Http\Middleware\VerifyCsrfToken::class)
        ->post('/two-factor/verify')->assertOk()->assertSee('code checked');
});

it('does not let a user without 2FA skip setup through the challenge page', function () {
    $this->actingAs(makeUser())->get('/two-factor/verify')->assertRedirect(route('two-factor.setup'));
});
