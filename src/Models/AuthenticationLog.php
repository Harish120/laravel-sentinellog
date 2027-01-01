<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Models;

use Harryes\SentinelLog\Models\Concerns\HidesSessionSecrets;
use Harryes\SentinelLog\Models\Concerns\LimitsStoredHeaders;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\MorphTo;

/**
 * @property int            $id
 * @property string         $event_name
 * @property string         $ip_address
 * @property string         $user_agent
 * @property array<string, mixed> $device_info
 * @property array<string, mixed> $location
 * @property bool           $is_successful
 * @property string         $session_id
 * @property int            $authenticatable_id
 * @property string         $authenticatable_type
 * @property \Carbon\Carbon $event_at
 * @property \Carbon\Carbon $created_at
 * @property \Carbon\Carbon $updated_at
 */
class AuthenticationLog extends Model
{
    use HidesSessionSecrets;
    use LimitsStoredHeaders;

    protected $fillable = [
        'authenticatable_id',
        'authenticatable_type',
        'session_id',
        'event_name',
        'ip_address',
        'user_agent',
        'device_info',
        'location',
        'is_successful',
        'event_at',
        'cleared_at',
    ];

    protected $casts = [
        'device_info' => 'array',
        'location' => 'array',
        'is_successful' => 'boolean',
        'event_at' => 'datetime',
        'cleared_at' => 'datetime',
    ];

    public function getTable(): string
    {
        return config('sentinel-log.table_name', 'authentication_logs');
    }

    /**
     * Get the authenticatable model that the log belongs to.
     *
     * @phpstan-ignore-next-line
     */
    public function authenticatable(): MorphTo
    {
        return $this->morphTo();
    }

    /**
     * Get the session that the log belongs to.
     *
     * @phpstan-ignore-next-line
     */
    public function session(): BelongsTo
    {
        return $this->belongsTo(SentinelSession::class, 'session_id', 'session_id');
    }

    /**
     * Delete records older than the configured retention period.
     * Wire into your scheduler:
     *
     *   $schedule->call(fn () => AuthenticationLog::pruneOlderThan())->daily();
     */
    public static function pruneOlderThan(?int $days = null): int
    {
        $days   = $days ?? (int) config('sentinel-log.prune.days', 30);
        $cutoff = now()->subDays($days);
        $total  = 0;

        // In batches, so a large backlog doesn't hold one long lock on the
        // table while logins keep writing to it.
        do {
            $ids = static::where('event_at', '<', $cutoff)->orderBy('id')->limit(1000)->pluck('id');
            $total += $ids->isEmpty() ? 0 : static::whereIn('id', $ids)->delete();
        } while ($ids->count() === 1000);

        return $total;
    }
}
