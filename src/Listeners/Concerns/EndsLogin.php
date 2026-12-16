<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Listeners\Concerns;

use Closure;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Illuminate\Auth\Events\Login;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpKernel\Exception\HttpException;
use Throwable;

/**
 * For Login listeners that may have to undo the login. The user is already
 * signed in when the Login event fires, so refusing one means signing them out.
 *
 * @property SessionTrackingService $sessionService
 */
trait EndsLogin
{
    /**
     * Sign the user out of the guard they just logged in through. A bare
     * Auth::logout() acts on the default guard: a login refused on another
     * guard would stay signed in, and whoever was signed in on the default
     * guard would be logged out instead. The Logout listener then removes the
     * tracking record.
     */
    private function signOut(Login $event): void
    {
        Auth::guard($event->guard)->logout();
    }

    /**
     * Run a Login listener, undoing the login if it fails unexpectedly.
     * Otherwise the failure would leave a session that is neither tracked
     * nor logged, and can't be revoked.
     *
     * @param Closure(): void $listener
     */
    private function endLoginOnFailure(Login $event, Closure $listener): void
    {
        try {
            $listener();
        } catch (HttpException $e) {
            throw $e; // a deliberate refusal, already signed out
        } catch (Throwable $e) {
            // Each step may hit the same failure, so one must not stop the other.
            foreach ([
                fn () => $this->sessionService->endTracking($event->guard),
                fn () => $this->signOut($event),
            ] as $step) {
                try {
                    $step();
                } catch (Throwable $stepFailure) {
                    report($stepFailure);
                }
            }

            throw $e;
        }
    }
}
