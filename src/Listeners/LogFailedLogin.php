<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Listeners;

use Harryes\SentinelLog\Support\AuditLog;
use Harryes\SentinelLog\Contracts\NotifiableWithFailedAttempt;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Services\BruteForceProtectionService;
use Harryes\SentinelLog\Services\DeviceFingerprintService;
use Harryes\SentinelLog\Services\GeolocationService;
use Illuminate\Auth\Events\Failed;
use Throwable;

class LogFailedLogin
{
    protected DeviceFingerprintService $fingerprintService;

    protected GeolocationService $geoService;

    protected BruteForceProtectionService $bruteForceService;

    public function __construct(
        DeviceFingerprintService $fingerprintService,
        GeolocationService $geoService,
        BruteForceProtectionService $bruteForceService
    ) {
        $this->fingerprintService = $fingerprintService;
        $this->geoService = $geoService;
        $this->bruteForceService = $bruteForceService;
    }

    public function handle(Failed $event): void
    {
        $accountKey = $this->bruteForceService->accountKey($event->user, $event->credentials);

        // Already blocked or throttled: the attempt is refused below without
        // writing another row or sending another alert. This caps how many rows
        // (each holding attacker-chosen headers) a flood of attempts can create.
        // The logging switches only decide whether the attempt is written
        // down. It is counted and checked below either way.
        if (AuditLog::enabled('failed') && ! $this->bruteForceService->isThrottled($accountKey, (string) request()->ip(), $event->user)) {
            // Logging must never decide whether the attempt is counted. If it
            // could throw past this point, anything that breaks it (a bad
            // header, the database, the mail server) would switch throttling off.
            try {
                $this->record($event);
            } catch (Throwable $e) {
                report($e);
            }
        }

        // Counted before the geo-fence can refuse it. Otherwise guesses from a
        // blocked country would never be throttled.
        $this->bruteForceService->checkBruteForce($accountKey, $event->user);
        $this->bruteForceService->checkGeoFence($event->user);
    }

    private function record(Failed $event): void
    {
        // Record the attempt BEFORE running checks — checkGeoFence() and
        // checkBruteForce() can abort(), so any create() after them is never reached.
        $log = AuthenticationLog::create([
            'authenticatable_id'   => $event->user?->getKey(),
            'authenticatable_type' => $event->user !== null ? get_class($event->user) : null,
            'event_name'           => 'failed',
            'ip_address'           => request()->ip(),
            'user_agent'           => request()->userAgent(),
            'device_info'          => $this->fingerprintService->generate(),
            'location'             => $this->geoService->getLocation((string) request()->ip()),
            'is_successful'        => false,
            'event_at'             => now(),
        ]);

        // Notify BEFORE checks — checkGeoFence/checkBruteForce can abort(), which
        // would skip this notification for the threshold-crossing attempt.
        if ($event->user instanceof NotifiableWithFailedAttempt) {
            $event->user->notifyFailedAttempt($log);
        }
    }
}
