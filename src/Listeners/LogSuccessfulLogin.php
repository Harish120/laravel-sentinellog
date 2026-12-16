<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Listeners;

use Exception;
use Harryes\SentinelLog\Contracts\TwoFactorAuthenticatable;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Notifications\NewDeviceLogin;
use Harryes\SentinelLog\Notifications\NewLocationLogin;
use Harryes\SentinelLog\Notifications\SessionHijackingDetected;
use Harryes\SentinelLog\Services\BruteForceProtectionService;
use Harryes\SentinelLog\Services\DeviceFingerprintService;
use Harryes\SentinelLog\Services\GeolocationService;
use Harryes\SentinelLog\Services\LocationVerificationService;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
use Illuminate\Auth\Events\Login;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Notifications\Notification as BaseNotification;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Notification;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Throwable;

class LogSuccessfulLogin
{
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
        try {
            $this->process($event);
        } catch (HttpException $e) {
            throw $e; // a deliberate refusal, already logged out
        } catch (Throwable $e) {
            // The user is already signed in when this event fires. Failing here
            // without signing them out would leave a session that is neither
            // tracked nor logged, and can't be revoked.
            $this->abandonLogin($event);

            throw $e;
        }
    }

    private function abandonLogin(Login $event): void
    {
        // Each step may hit the same failure, so one must not stop the other.
        foreach ([
            fn () => $this->sessionService->terminate($this->sessionService->currentTrackingId()),
            fn () => Auth::guard($event->guard)->logout(),
        ] as $step) {
            try {
                $step();
            } catch (Throwable $e) {
                report($e);
            }
        }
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

    private function process(Login $event): void
    {
        if (! config('sentinel-log.enabled', true) || ! config('sentinel-log.events.login', true)) {
            return;
        }

        if ($this->bruteForceService->isIpBlocked(request()->ip())) {
            Auth::logout();
            $this->sessionService->terminate($this->sessionService->currentTrackingId());
            abort(403, 'Your IP has been blocked due to suspicious activity.');
        }

        // A throttled account must stay throttled even when the attacker finally
        // guesses the right password, otherwise the throttle is meaningless.
        if ($this->bruteForceService->isAccountLocked($event->user, request()->ip())) {
            Auth::logout();
            $this->sessionService->terminate(session()->getId());
            abort(429, 'Too many login attempts. Please try again later.');
        }

        try {
            $session = $this->sessionService->track($event->user, $event->guard);
        } catch (Exception $e) {
            // Auth::login() already completed — log the real reason before calling
            // Auth::logout() so the audit trail shows session_limit_exceeded, not
            // a misleading voluntary 'logout' entry from the Logout event.
            AuthenticationLog::create([
                'authenticatable_id'   => $event->user->getKey(),
                'authenticatable_type' => get_class($event->user),
                'event_name'           => 'session_limit_exceeded',
                'ip_address'           => request()->ip(),
                'user_agent'           => request()->userAgent(),
                'is_successful'        => false,
                'event_at'             => now(),
            ]);
            Auth::logout();
            abort(403, $e->getMessage());
        }

        $sessionId = $session !== null ? $session->session_id : session()->getId();
        $deviceInfo  = $this->fingerprintService->generate();
        $deviceToken = $this->fingerprintService->token();
        $location    = $this->geoService->getLocation(request()->ip());

        // Assess against historical data BEFORE recording this login.
        // Once the row is inserted the same queries would always find the current
        // login and produce wrong results (new-device / new-location would never fire).
        $isNewDevice = config('sentinel-log.notifications.new_device.enabled', false)
            && $this->fingerprintService->isNewDevice($event->user, $deviceToken);

        $isNewLocation = config('sentinel-log.location_verification.enabled', true)
            && $this->locationVerificationService->isNewLocation($event->user, $location);

        // Geo-fence check must run BEFORE recording the login — otherwise a blocked
        // user gets a is_successful = true audit entry before the abort fires.
        // Auth::login() already completed so we must also logout + clean up the
        // sentinel session before re-throwing to prevent auth bypass on next request.
        try {
            $this->bruteForceService->checkGeoFence($event->user);
        } catch (HttpException $e) {
            Auth::logout();
            $this->sessionService->terminate($sessionId);
            throw $e;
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
            $this->alert($event->user, new NewDeviceLogin($log));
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

        if ($session !== null) {
            $hijacking = $this->sessionService->detectHijacking($session);
            if ($hijacking) {
                if (config('sentinel-log.notifications.session_hijacking.enabled', true)) {
                    $this->alert($event->user, new SessionHijackingDetected($hijacking['session'], $hijacking['reason']));
                }
                AuthenticationLog::create([
                    'authenticatable_id' => $event->user->getKey(),
                    'authenticatable_type' => get_class($event->user),
                    'session_id' => $sessionId,
                    'event_name'    => 'hijacking_detected',
                    'ip_address'    => request()->ip(),
                    'user_agent'    => request()->userAgent(),
                    'device_info'   => $deviceInfo,
                    'location'      => $location,
                    'is_successful' => false,
                    'event_at'      => now(),
                ]);
            }
        }
    }
}
