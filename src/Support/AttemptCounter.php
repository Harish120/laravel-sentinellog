<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Support;

use Illuminate\Database\DetectsConcurrencyErrors;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Cache;

/**
 * Counts attempts within a time window, without losing any when requests
 * arrive in parallel.
 *
 * Laravel's RateLimiter creates its counter at 0 and increments it in a second
 * step. When several first requests overlap, one of them can mistake that for
 * an expired counter and set it back to 1, forgetting the others. Here the
 * request that creates the counter counts itself in the same step.
 *
 * A database cache store can refuse the write while another request holds
 * a lock (SQLite, the default in new Laravel apps, does this under parallel
 * requests; MySQL and PostgreSQL report deadlocks). The guess has already
 * been checked by then, so failing here would answer it without counting
 * it. The count is tried again a few times instead.
 */
class AttemptCounter
{
    use DetectsConcurrencyErrors;

    private const TRIES = 5;

    /**
     * Count one attempt and return the total in the current window.
     */
    public static function hit(string $key, int $seconds): int
    {
        for ($try = 1; ; $try++) {
            try {
                return self::count($key, $seconds);
            } catch (QueryException $e) {
                if ($try >= self::TRIES || ! (new self())->causedByConcurrencyError($e)) {
                    throw $e;
                }

                usleep(random_int(10_000, 50_000) * $try);
            }
        }
    }

    private static function count(string $key, int $seconds): int
    {
        if (Cache::add($key, 1, $seconds)) {
            return 1;
        }

        $attempts = (int) Cache::increment($key);

        // The counter expired between the two calls. Some stores then create
        // it again with no expiry, which would never let the user back in.
        if ($attempts <= 1) {
            Cache::put($key, 1, $seconds);

            return 1;
        }

        return $attempts;
    }
}
