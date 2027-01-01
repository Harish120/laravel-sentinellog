<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Middleware;

use Closure;
use Harryes\SentinelLog\Contracts\TwoFactorAuthenticatable;
use Harryes\SentinelLog\Services\TrustedDeviceService;
use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use LogicException;
use Symfony\Component\HttpFoundation\Response as SymfonyResponse;

class EnforceTwoFactorAuthentication
{
    public function __construct(
        private TwoFactorAuthenticationService $twoFactorService,
        private ?TrustedDeviceService $trustedDevices = null,
    ) {}

    /**
     * Handle the incoming request.
     */
    public function handle(Request $request, Closure $next): SymfonyResponse
    {
        $user = $request->user();

        if (! $user instanceof TwoFactorAuthenticatable) {
            // When 2FA is required, a signed-in user who cannot do 2FA must not
            // get through. Letting them pass (and only reporting it) would make
            // a missing interface on one model silently switch the requirement
            // off for every account of that type.
            if ($user !== null && config('sentinel-log.two_factor.required', false)) {
                report(new LogicException(
                    'SentinelLog: two_factor.required is true but ' . get_class($user) . ' does not implement TwoFactorAuthenticatable. Access was denied.'
                ));

                abort(403, 'Two-factor authentication is required for this account.');
            }

            return $next($request);
        }

        // User has 2FA configured: they must complete the TOTP challenge in this
        // session, and the verification must belong to THIS user.
        // A browser the user chose to trust passes the challenge by itself.
        if (
            $this->twoFactorService->isSetup($user)
            && ! $this->twoFactorService->upgradeLegacyVerification($user)
            && ! ($this->trustedDevices ?? app(TrustedDeviceService::class))->passChallenge($user, $request)
        ) {
            return $this->redirectUnlessOn($request, $next, 'verify_route', 'two-factor.verify');
        }

        // 2FA is required but user has not set it up yet — redirect to setup
        if ($this->twoFactorService->isRequired($user) && ! $this->twoFactorService->isSetup($user)) {
            return $this->redirectUnlessOn($request, $next, 'setup_route', 'two-factor.setup');
        }

        return $next($request);
    }

    /**
     * Send the user to the setup or verify page, or let the request through
     * when it already is that page, or one of its sub-routes such as the POST
     * that submits the code (e.g. two-factor.verify.store). The middleware is
     * often applied to a whole route group; without this, a group that
     * contains the page itself redirects to itself forever.
     */
    private function redirectUnlessOn(Request $request, Closure $next, string $configKey, string $default): SymfonyResponse
    {
        $route = config("sentinel-log.two_factor.{$configKey}", $default);

        abort_unless(
            Route::has($route),
            500,
            "SentinelLog: 2FA route \"{$route}\" is not defined. Add it to your application or update sentinel-log.two_factor.{$configKey}."
        );

        if ($request->routeIs($route, $route . '.*')) {
            return $next($request);
        }

        return redirect()->route($route);
    }
}
