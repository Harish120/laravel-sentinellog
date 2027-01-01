<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Listeners;

use Harryes\SentinelLog\Support\SessionReference;
use Harryes\SentinelLog\Support\AuditLog;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Services\GeolocationService;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Illuminate\Auth\Events\Logout;

class LogSuccessfulLogout
{
    protected GeolocationService $geoService;

    protected SessionTrackingService $sessionService;

    public function __construct(GeolocationService $geoService, SessionTrackingService $sessionService)
    {
        $this->geoService = $geoService;
        $this->sessionService = $sessionService;
    }

    public function handle(Logout $event): void
    {
        // Guard against null — Auth::logout() called on an already-logged-out guard
        // (which can happen in error-path listeners) fires a second Logout event
        // with $user = null.
        if ($event->user === null) {
            return;
        }

        // Use the ID this login was tracked under. The live session ID has usually
        // been regenerated since then and would not match the stored record.
        $sessionId = $this->sessionService->currentTrackingId($event->guard) ?? SessionReference::trackingId(session()->getId());

        // Done first, and even when logout logging is off: the login is over
        // whether or not it can be, or should be, written to the log.
        $this->sessionService->endTracking($event->guard);

        if (! AuditLog::enabled('logout')) {
            return;
        }

        AuthenticationLog::create([
            'authenticatable_id'   => $event->user->getKey(),
            'authenticatable_type' => get_class($event->user),
            'session_id'           => $sessionId,
            'event_name'           => 'logout',
            'ip_address'           => request()->ip(),
            'user_agent'           => request()->userAgent(),
            'location'             => $this->geoService->getLocation(request()->ip()),
            'is_successful'        => true,
            'event_at'             => now(),
        ]);
    }
}
