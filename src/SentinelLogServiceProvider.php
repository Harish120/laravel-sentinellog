<?php

declare(strict_types=1);

namespace Harryes\SentinelLog;

use Illuminate\Foundation\Http\Kernel as FoundationHttpKernel;
use Illuminate\Contracts\Http\Kernel as HttpKernel;
use Harryes\SentinelLog\Listeners\EndOtherSessionsOnDeviceLogout;
use Illuminate\Auth\Events\OtherDeviceLogout;
use Harryes\SentinelLog\Channels\CustomWebhookChannel;
use Harryes\SentinelLog\Channels\DiscordWebhookChannel;
use Harryes\SentinelLog\Channels\SlackWebhookChannel;
use Harryes\SentinelLog\Channels\TeamsWebhookChannel;
use Harryes\SentinelLog\Channels\TelegramWebhookChannel;
use Harryes\SentinelLog\Http\Controllers\LocationVerificationController;
use Harryes\SentinelLog\Listeners\EndSessionsOnPasswordReset;
use Harryes\SentinelLog\Listeners\LogFailedLogin;
use Harryes\SentinelLog\Listeners\LogSsoLogin;
use Harryes\SentinelLog\Listeners\LogSuccessfulLogin;
use Harryes\SentinelLog\Listeners\LogSuccessfulLogout;
use Harryes\SentinelLog\Listeners\ResetTwoFactorVerification;
use Harryes\SentinelLog\Console\PruneCommand;
use Harryes\SentinelLog\Middleware\EnforceGeoFencing;
use Harryes\SentinelLog\Middleware\EnforceTwoFactorAuthentication;
use Harryes\SentinelLog\Middleware\TrackSessionActivity;
use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

class SentinelLogServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/sentinel-log.php', 'sentinel-log');
    }

    public function boot(): void
    {
        $this->publishes([__DIR__ . '/../config/sentinel-log.php' => config_path('sentinel-log.php')], 'sentinel-log-config');
        $this->loadMigrationsFrom(__DIR__ . '/../database/migrations');
        $this->loadViewsFrom(__DIR__ . '/../resources/views', 'sentinel-log');

        if ($this->app->runningInConsole()) {
            $this->commands([PruneCommand::class]);
        }

        $this->publishes([__DIR__ . '/../resources/views' => resource_path('views/sentinel-log')], 'sentinel-log-views');
        // Registered first so no other listener sees a 2FA verification left
        // over from an earlier login in the same session.
        Event::listen(Login::class, ResetTwoFactorVerification::class);
        Event::listen(Logout::class, ResetTwoFactorVerification::class);
        Event::listen(Login::class, LogSsoLogin::class);
        Event::listen(Login::class, LogSuccessfulLogin::class);
        Event::listen(Logout::class, LogSuccessfulLogout::class);
        Event::listen(Failed::class, LogFailedLogin::class);
        Event::listen(PasswordReset::class, EndSessionsOnPasswordReset::class);
        Event::listen(OtherDeviceLogout::class, EndOtherSessionsOnDeviceLogout::class);

        // Always register aliases — both middleware self-guard when their feature
        // is disabled, so registering unconditionally is safe. Conditional registration
        // caused "Target class does not exist" 500 errors when apps referenced the
        // alias before enabling the feature in config.
        Route::aliasMiddleware('sentinel-log.2fa', EnforceTwoFactorAuthentication::class);
        Route::aliasMiddleware('sentinel-log.geofence', EnforceGeoFencing::class);
        Route::aliasMiddleware('sentinel-log.sessions', TrackSessionActivity::class);

        // Session revocation ("deny this login"), the password-change sign-out
        // and idle-session expiry only work if this runs on authenticated
        // requests, so it is added to the web group, and to the api group for
        // SPAs that sign in with session cookies (Sanctum). Token requests have
        // no session and pass straight through. Set sessions.track_activity to
        // false to apply the 'sentinel-log.sessions' alias to routes yourself.
        if (config('sentinel-log.sessions.enabled', true) && config('sentinel-log.sessions.track_activity', true)) {
            $this->addToMiddlewareGroups(TrackSessionActivity::class, ['web', 'api']);
        }

        // These are all optional notification channels. Registering the drivers
        // here has no effect on its own, a notification only reaches one if a
        // user adds its name to that notification's channels in config, so
        // mail-only installs are completely unaffected.
        Notification::extend('slack', fn () => new SlackWebhookChannel());
        Notification::extend('discord', fn () => new DiscordWebhookChannel());
        Notification::extend('teams', fn () => new TeamsWebhookChannel());
        Notification::extend('telegram', fn () => new TelegramWebhookChannel());
        Notification::extend('webhook', fn () => new CustomWebhookChannel());

        if (config('sentinel-log.location_verification.enabled', true)) {
            Route::group(['middleware' => ['web'], 'prefix' => 'sentinel-log/location'], function () {
                // GET shows confirmation pages — prevents email scanners from auto-actioning
                Route::get('verify/{token}', [LocationVerificationController::class, 'verifyConfirm'])
                    ->name('sentinel-log.location.verify');
                Route::get('deny/{token}', [LocationVerificationController::class, 'denyConfirm'])
                    ->name('sentinel-log.location.deny');

                // POST routes perform the actual actions after user confirms
                Route::post('verify/{token}', [LocationVerificationController::class, 'verify'])
                    ->name('sentinel-log.location.verify.confirm');
                Route::post('deny/{token}', [LocationVerificationController::class, 'deny'])
                    ->name('sentinel-log.location.deny.confirm');
            });
        }
    }

    /**
     * Add the middleware through the HTTP kernel, not just the router. The
     * kernel keeps its own copy of the groups and copies it over the router's
     * whenever its middleware changes, which other packages do while booting
     * (Sanctum does). Anything added only to the router would be dropped.
     *
     * @param list<string> $groups
     */
    private function addToMiddlewareGroups(string $middleware, array $groups): void
    {
        $this->appendToGroups($this->app->make(HttpKernel::class), $middleware, $groups);
    }

    /**
     * @param list<string> $groups
     */
    private function appendToGroups(object $kernel, string $middleware, array $groups): void
    {
        foreach ($groups as $group) {
            if ($kernel instanceof FoundationHttpKernel) {
                if (array_key_exists($group, $kernel->getMiddlewareGroups())) {
                    $kernel->appendMiddlewareToGroup($group, $middleware);
                }

                continue;
            }

            if (array_key_exists($group, $this->app['router']->getMiddlewareGroups())) {
                $this->app['router']->pushMiddlewareToGroup($group, $middleware);
            }
        }
    }
}
