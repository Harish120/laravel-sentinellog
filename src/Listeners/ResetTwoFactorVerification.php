<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Listeners;

use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
use Illuminate\Auth\Events\Login;
use Illuminate\Auth\Events\Logout;

/**
 * Removes 2FA verifications that must not survive a login or logout.
 *
 * Laravel keeps session data across the session ID change at login, so a
 * verification from an earlier login in the same browser (possibly a
 * different account) would otherwise still be present. Without this reset,
 * an attacker with a stolen password could pass 2FA on their own account,
 * then log in as the victim in the same session and skip the victim's 2FA.
 *
 * On login, a verification bound to the SAME user who is logging in is kept.
 * That supports flows that check the code before calling Auth::login().
 * Verifications bound to anyone else, and the unbound legacy flag, are
 * cleared. On logout everything is cleared.
 *
 * This is a security control, not logging, so it deliberately ignores the
 * `enabled` and `events.*` logging switches.
 */
class ResetTwoFactorVerification
{
    public function __construct(private TwoFactorAuthenticationService $twoFactorService) {}

    public function handle(Login|Logout $event): void
    {
        if (! app()->bound('session')) {
            return;
        }

        if ($event instanceof Login && $this->twoFactorService->isVerified($event->user)) {
            session()->forget(TwoFactorAuthenticationService::LEGACY_VERIFIED_KEY);

            return;
        }

        $this->twoFactorService->clearVerification();
    }
}
