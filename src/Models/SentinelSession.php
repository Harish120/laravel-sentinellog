<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Models;

use Harryes\SentinelLog\Models\Concerns\HidesSessionSecrets;
use Harryes\SentinelLog\Models\Concerns\LimitsStoredHeaders;
use Harryes\SentinelLog\Support\NotificationFormatter;
use Harryes\SentinelLog\Support\SessionReference;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\MorphTo;

/**
 * @property int            $id
 * @property string         $session_id
 * @property string         $ip_address
 * @property string|null    $user_agent
 * @property array<string, mixed> $device_info
 * @property array<string, mixed> $location
 * @property int            $authenticatable_id
 * @property string         $authenticatable_type
 * @property \Carbon\Carbon $last_activity
 * @property \Carbon\Carbon $created_at
 * @property \Carbon\Carbon $updated_at
 * @property-read string|null $reference
 * @property-read string $device
 * @property-read bool $is_current
 */
class SentinelSession extends Model
{
    use HidesSessionSecrets;
    use LimitsStoredHeaders;

    protected $table = 'sentinel_sessions';

    protected $fillable = [
        'authenticatable_id',
        'authenticatable_type',
        'session_id',
        'ip_address',
        'user_agent',
        'device_info',
        'location',
        'last_activity',
    ];

    protected $casts = [
        'device_info' => 'array',
        'location' => 'array',
        'last_activity' => 'datetime',
    ];

    /**
     * Set by SessionTrackingService::activeSessions(). Not a column.
     */
    protected bool $current = false;

    /**
     * Mark this as the session of the request being handled.
     */
    public function markCurrent(bool $current = true): static
    {
        $this->current = $current;

        return $this;
    }

    /**
     * A stable reference to this session that is safe to put in a page or URL,
     * unlike the session ID. Pass it to SessionTrackingService::revokeSession().
     */
    public function getReferenceAttribute(): ?string
    {
        return SessionReference::for($this->session_id);
    }

    /**
     * A short description such as "Firefox on macOS".
     */
    public function getDeviceAttribute(): string
    {
        return NotificationFormatter::device($this->device_info ?? ['browser' => $this->user_agent]);
    }

    public function getIsCurrentAttribute(): bool
    {
        return $this->current;
    }

    /**
     * Get the authenticatable model that the session belongs to.
     *
     * @phpstan-ignore-next-line
     */
    public function authenticatable(): MorphTo
    {
        return $this->morphTo();
    }

    /**
     * Get the authentication logs for the session.
     *
     * @phpstan-ignore-next-line
     */
    public function logs(): HasMany
    {
        return $this->hasMany(AuthenticationLog::class, 'session_id', 'session_id');
    }
}
