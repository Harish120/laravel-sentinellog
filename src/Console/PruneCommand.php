<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Console;

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Services\BruteForceProtectionService;
use Harryes\SentinelLog\Services\LocationVerificationService;
use Harryes\SentinelLog\Services\SessionTrackingService;
use Harryes\SentinelLog\Services\SsoAuthenticationService;
use Harryes\SentinelLog\Services\TrustedDeviceService;
use Illuminate\Console\Command;

/**
 * One command for all of the package's housekeeping. Schedule it daily:
 *
 *   Schedule::command('sentinel-log:prune')->daily();
 *
 * Authentication logs hold IP addresses, locations and attacker-supplied
 * headers, so they should not be kept longer than needed. Set
 * `prune.enabled` to false to keep everything (the command then deletes nothing).
 */
class PruneCommand extends Command
{
    protected $signature = 'sentinel-log:prune
                            {--days= : Keep this many days of logs instead of prune.days}';

    protected $description = 'Delete old authentication logs and expired SentinelLog records';

    public function handle(
        BruteForceProtectionService $bruteForce,
        LocationVerificationService $locationVerifications,
        SessionTrackingService $sessions,
        SsoAuthenticationService $sso,
        TrustedDeviceService $trustedDevices,
    ): int {
        if (! config('sentinel-log.prune.enabled', true)) {
            $this->components->info('Pruning is disabled (sentinel-log.prune.enabled). Nothing was deleted.');

            return self::SUCCESS;
        }

        $option = $this->option('days');

        // A typo must stop the command: falling back to the configured
        // period would delete logs the admin asked to keep.
        if ($option !== null && preg_match('/^-?\d+$/', trim((string) $option)) !== 1) {
            $this->components->error('--days must be a whole number of days, for example --days=90.');

            return self::INVALID;
        }

        $days = $option !== null ? (int) trim((string) $option) : (int) config('sentinel-log.prune.days', 30);

        if ($days < 1) {
            $this->components->error('--days must be at least 1.');

            return self::INVALID;
        }

        $results = [
            "Authentication logs older than {$days} days"    => AuthenticationLog::pruneOlderThan($days),
            "Answered location checks older than {$days} days" => $locationVerifications->pruneActionedOlderThan($days),
            'Expired location checks'                         => $locationVerifications->pruneExpired(),
            'Expired IP blocks'                               => $bruteForce->pruneExpired(),
            'Stale tracked sessions'                          => $sessions->pruneStale(),
            'Expired SSO tokens'                              => $sso->pruneExpired(),
            'Expired trusted devices'                         => $trustedDevices->pruneExpired(),
        ];

        foreach ($results as $label => $count) {
            $this->components->twoColumnDetail($label, (string) $count);
        }

        return self::SUCCESS;
    }
}
