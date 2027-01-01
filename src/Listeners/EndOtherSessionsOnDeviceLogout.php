<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Listeners;

use Harryes\SentinelLog\Services\SessionTrackingService;
use Illuminate\Auth\Events\OtherDeviceLogout;

/**
 * Laravel's Auth::logoutOtherDevices() (Jetstream's "Log Out Other Browser
 * Sessions") re-hashes the same password so other sessions fail Laravel's
 * AuthenticateSession check. That is not a password change: no alert and no
 * `password_changed` entry. The user asked to sign out everywhere else, so
 * the package ends the other tracked sessions and "remember me" too, which
 * also covers apps that don't use AuthenticateSession.
 */
class EndOtherSessionsOnDeviceLogout
{
    public function __construct(private SessionTrackingService $sessions) {}

    public function handle(OtherDeviceLogout $event): void
    {
        $this->sessions->otherDevicesLoggedOut($event->user, $event->guard);
    }
}
