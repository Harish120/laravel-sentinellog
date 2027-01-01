<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Listeners;

use Harryes\SentinelLog\Services\SessionTrackingService;
use Illuminate\Auth\Events\PasswordReset;

/**
 * A password reset ("forgot password") usually happens signed out, so no
 * session is there to notice the change. Sign out every session and
 * "remember me" device of the user, and tell them.
 *
 * A security control, not logging, so it ignores the logging switches.
 */
class EndSessionsOnPasswordReset
{
    public function __construct(private SessionTrackingService $sessions) {}

    public function handle(PasswordReset $event): void
    {
        $this->sessions->passwordChanged($event->user);
    }
}
