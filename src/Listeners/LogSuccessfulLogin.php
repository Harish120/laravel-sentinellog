<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Listeners;

use Harryes\SentinelLog\Support\SessionReference;
use Harryes\SentinelLog\Support\AuditLog;
use Exception;
use Harryes\SentinelLog\Contracts\TwoFactorAuthenticatable;
use Harryes\SentinelLog\Events\NewDeviceDetected;
use Harryes\SentinelLog\Support\SecurityEvents;
use Harryes\SentinelLog\Listeners\Concerns\EndsLogin;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Notifications\NewDeviceLogin;
use Harryes\SentinelLog\Notifications\NewLocationLogin;
use Harryes\SentinelLog\Services\BruteForceProtectionService;
use Harryes\SentinelLog\Services\DeviceFingerprintService;
use Harryes\SentinelLog\Services\GeolocationService;
use Harryes\SentinelLog\Services\LocationVerificationService;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Recaller;
use Illuminate\Auth\SessionGuard;
use Illuminate\Support\Facades\Auth;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Notifications\Notification as BaseNotification;
use Illuminate\Support\Facades\Notification;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Throwable;

class LogSuccessfulLogin
{
    use EndsLogin;

    protected DeviceFingerprintService $fingerprintService;

    protected GeolocationService $geoService;

    protected TwoFactorAuthenticationService $twoFactorService;

    protected SessionTrackingService $sessionService;

    protected BruteForceProtectionService $bruteForceService;

    protected LocationVerificationService $locationVerificationService;

    public function __construct(
        DeviceFingerprintService $fingerprintService,
        GeolocationService $geoService,
        TwoFactorAuthenticationService $twoFactorService,
        SessionTrackingService $sessionService,
        BruteForceProtectionService $bruteForceService,
        LocationVerificationService $locationVerificationService
    ) {
        $this->fingerprintService = $fingerprintService;
        $this->geoService = $geoService;
        $this->twoFactorService = $twoFactorService;
        $this->sessionService = $sessionService;
        $this->bruteForceService = $bruteForceService;
        $this->locationVerificationService = $locationVerificationService;
    }

    public function handle(Login $event): void
    {
        $this->endLoginOnFailure($event, fn () => $this->process($event));
    }

    /**
     * Send an alert without letting a delivery failure (e.g. the mail server
     * being down) block the login.
     */
    private function alert(Authenticatable $user, BaseNotification $notification): void
    {
        try {
            Notification::send($user, $notification);
        } catch (Throwable $e) {
            report($e);
        }
    }

    /**
     * Whether this login came from a "remember me" cookie created before the
     * user's password last changed. The cookie carries the password hash it
     * was made with (raw, or as an HMAC on newer Laravel). Laravel 13 refuses
     * such a cookie itself; earlier versions sign the browser straight in.
     */
    private function rememberCookieOutdated(Login $event): bool
    {
        if (! config('sentinel-log.sessions.end_on_password_change', true)) {
            return false;
        }

        $guard = Auth::guard($event->guard);

        if (! $guard instanceof SessionGuard || ! $guard->viaRemember()) {
            return false;
        }

        $cookie = request()->cookies->get($guard->getRecallerName());
        $recaller = is_string($cookie) ? new Recaller($cookie) : null;

        if ($recaller === null || ! $recaller->valid()) {
            return false; // not a cookie the guard would have accepted
        }

        $password = (string) $event->user->getAuthPassword();
        $carried  = $recaller->hash();

        $hmac = $this->cookiePasswordHash($guard, $password);

        return ! hash_equals($password, $carried)
            && ! ($hmac !== null && hash_equals($hmac, $carried));
    }

    /**
     * The password hash as the guard writes it into a "remember me" cookie on
     * Laravel versions that HMAC it (hashPasswordForCookie). Older versions
     * write the raw hash, and this returns null.
     */
    private function cookiePasswordHash(object $guard, string $password): ?string
    {
        return method_exists($guard, 'hashPasswordForCookie') ? $guard->hashPasswordForCookie($password) : null;
    }

    private function process(Login $event): void
    {
        // A security check, so it runs whatever the logging switches say.
        // Signing out here leaves this request a guest: the app's normal
        // handling sends them to the login page.
        if ($this->rememberCookieOutdated($event)) {
            $this->signOut($event);

            return;
        }

        // The logging switches only decide what is written below. Every
        // check runs either way.
        $logging = AuditLog::enabled('login');

        if ($this->bruteForceService->isIpBlocked(request()->ip())) {
            $this->signOut($event);
            abort(403, 'Your IP has been blocked due to suspicious activity.');
        }

        // A throttled account must stay throttled even when the attacker finally
        // guesses the right password, otherwise the throttle is meaningless.
        if ($this->bruteForceService->isAccountLocked($event->user, request()->ip())) {
            $this->signOut($event);
            abort(429, 'Too many login attempts. Please try again later.');
        }

        try {
            $session = $this->sessionService->track($event->user, $event->guard);
        } catch (Exception $e) {
            // Auth::login() already completed — log the real reason before calling
            // Auth::logout() so the audit trail shows session_limit_exceeded, not
            // a misleading voluntary 'logout' entry from the Logout event.
            if ($logging) {
                AuthenticationLog::create([
                    'authenticatable_id'   => $event->user->getKey(),
                    'authenticatable_type' => get_class($event->user),
                    'event_name'           => 'session_limit_exceeded',
                    'ip_address'           => request()->ip(),
                    'user_agent'           => request()->userAgent(),
                    'is_successful'        => false,
                    'event_at'             => now(),
                ]);
            }
            $this->signOut($event);
            abort(403, $e->getMessage());
        }

        $sessionId = $session !== null ? $session->session_id : SessionReference::trackingId(session()->getId());
        $deviceInfo  = $this->fingerprintService->generate();
        $deviceToken = $this->fingerprintService->token();
        $location    = null;
        $notifyNewDevice = config('sentinel-log.notifications.new_device.enabled', false);
        $isNewDevice = $isNewLocation = false;

        // New-device and new-location checks compare this login with the
        // logged ones, so they need login logging. Without it the login would
        // never be recorded, and the same "new" place would alert every time.
        if ($logging) {
            $location = $this->geoService->getLocation(request()->ip());

            // Assess against historical data BEFORE recording this login.
            // Once the row is inserted the same queries would always find the current
            // login and produce wrong results (new-device / new-location would never fire).
            $isNewDevice = $this->fingerprintService->isNewDevice($event->user, $deviceToken);

            $isNewLocation = config('sentinel-log.location_verification.enabled', true)
                && $this->locationVerificationService->isNewLocation($event->user, $location);
        }

        // Geo-fence check must run BEFORE recording the login — otherwise a blocked
        // user gets a is_successful = true audit entry before the abort fires.
        // Auth::login() already completed so we must also logout + clean up the
        // sentinel session before re-throwing to prevent auth bypass on next request.
        try {
            $this->bruteForceService->checkGeoFence($event->user);
        } catch (HttpException $e) {
            $this->signOut($event);
            throw $e;
        }

        if (! $logging) {
            $this->bruteForceService->clearAccountAttempts($event->user, request()->ip());

            return;
        }

        $log = AuthenticationLog::create([
            'authenticatable_id' => $event->user->getKey(),
            'authenticatable_type' => get_class($event->user),
            'session_id' => $sessionId,
            'event_name' => 'login',
            'ip_address' => request()->ip(),
            'user_agent' => request()->userAgent(),
            'device_info' => $deviceInfo,
            'location'    => $location,
            'is_successful' => true,
            'event_at'    => now(),
        ]);

        $this->bruteForceService->clearAccountAttempts($event->user, request()->ip());

        $user = $event->user;

        if ($user instanceof TwoFactorAuthenticatable) {
            if ($this->twoFactorService->isSetup($user) && ! $this->twoFactorService->isVerified($user)) {
                AuthenticationLog::create([
                    'authenticatable_id' => $event->user->getKey(),
                    'authenticatable_type' => get_class($event->user),
                    'session_id' => $sessionId,
                    'event_name'    => '2fa_required',
                    'ip_address'    => request()->ip(),
                    'user_agent'    => request()->userAgent(),
                    'device_info'   => $deviceInfo,
                    'location'      => $location,
                    'is_successful' => false,
                    'event_at'      => now(),
                ]);
            }
        }

        if ($isNewDevice) {
            SecurityEvents::dispatch(new NewDeviceDetected($event->user, $log));

            if ($notifyNewDevice) {
                $this->alert($event->user, new NewDeviceLogin($log));
            }
        }

        if ($isNewLocation) {
            $verification = $this->locationVerificationService->create(
                user: $event->user,
                ip: request()->ip(),
                location: $location,
                deviceInfo: $deviceInfo,
                userAgent: request()->userAgent() ?? '',
                sessionId: $sessionId,
            );
            $this->alert($event->user, new NewLocationLogin($verification));
        }
    }
}
