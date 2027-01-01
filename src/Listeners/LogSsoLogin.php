<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Listeners;

use Harryes\SentinelLog\Support\SessionReference;
use Harryes\SentinelLog\Support\AuditLog;
use Harryes\SentinelLog\Listeners\Concerns\EndsLogin;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Services\BruteForceProtectionService;
use Harryes\SentinelLog\Services\DeviceFingerprintService;
use Harryes\SentinelLog\Services\GeolocationService;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Harryes\SentinelLog\Services\SsoAuthenticationService;
use Illuminate\Auth\Events\Login;
use Illuminate\Contracts\Auth\Authenticatable;
use Symfony\Component\HttpKernel\Exception\HttpException;

class LogSsoLogin
{
    use EndsLogin;

    protected DeviceFingerprintService $fingerprintService;

    protected GeolocationService $geoService;

    protected SessionTrackingService $sessionService;

    protected BruteForceProtectionService $bruteForceService;

    protected SsoAuthenticationService $ssoService;

    public function __construct(
        DeviceFingerprintService $fingerprintService,
        GeolocationService $geoService,
        SessionTrackingService $sessionService,
        BruteForceProtectionService $bruteForceService,
        SsoAuthenticationService $ssoService
    ) {
        $this->fingerprintService = $fingerprintService;
        $this->geoService = $geoService;
        $this->sessionService = $sessionService;
        $this->bruteForceService = $bruteForceService;
        $this->ssoService = $ssoService;
    }

    public function handle(Login $event): void
    {
        // Only log logins that were actually authenticated by an SSO token in this
        // request. This listener used to validate whatever `sso_token` the
        // request carried. That consumed the token before checking whom it
        // belonged to, burned other users' tokens, and logged nothing when the
        // app had already used the token itself.
        if (! config('sentinel-log.sso.enabled', false) || ! $this->ssoService->wasAuthenticatedViaSso($event->user)) {
            return;
        }

        $this->endLoginOnFailure($event, fn () => $this->process($event));
    }

    private function process(Login $event): void
    {
        // Auth::login() already completed, so log out before re-throwing to
        // prevent an auth bypass on the next request.
        try {
            $this->bruteForceService->checkGeoFence($event->user);
        } catch (HttpException $e) {
            $this->signOut($event);
            throw $e;
        }

        $user = $event->user;

        try {
            $session = $this->sessionService->track($user, $event->guard);
        } catch (\Exception $e) {
            $this->signOut($event);
            abort(403, $e->getMessage());
        }

        $sessionId = $session !== null ? $session->session_id : SessionReference::trackingId(session()->getId());

        if (AuditLog::enabled('login')) {
            $this->record($user, $sessionId);
        }

        $this->bruteForceService->clearAccountAttempts($event->user, request()->ip());
    }

    private function record(Authenticatable $user, string $sessionId): void
    {
        AuthenticationLog::create([
            'authenticatable_id'   => $user->getAuthIdentifier(),
            'authenticatable_type' => get_class($user),
            'session_id'           => $sessionId,
            'event_name'           => 'sso_login',
            'ip_address'           => request()->ip(),
            'user_agent'           => request()->userAgent(),
            'device_info'          => $this->fingerprintService->generate(),
            'location'             => $this->geoService->getLocation(request()->ip()),
            'is_successful'        => true,
            'event_at'             => now(),
        ]);
    }
}
