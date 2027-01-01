<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Models;

use Illuminate\Database\Eloquent\Model;

/**
 * A browser a user chose to trust after passing 2FA, so it skips the 2FA
 * challenge until `expires_at`. Only the hash of its trust cookie is stored.
 *
 * @property int                 $id
 * @property string              $authenticatable_type
 * @property int                 $authenticatable_id
 * @property string              $token_hash
 * @property string              $credentials_fingerprint
 * @property string|null         $name
 * @property string|null         $ip_address
 * @property \Carbon\Carbon|null $last_used_at
 * @property \Carbon\Carbon      $expires_at
 * @property \Carbon\Carbon      $created_at
 * @property \Carbon\Carbon      $updated_at
 * @property-read bool           $is_current
 */
class TrustedDevice extends Model
{
    protected $table = 'sentinel_trusted_devices';

    protected $fillable = [
        'authenticatable_type',
        'authenticatable_id',
        'token_hash',
        'credentials_fingerprint',
        'name',
        'ip_address',
        'last_used_at',
        'expires_at',
    ];

    protected $hidden = ['token_hash', 'credentials_fingerprint', 'authenticatable_type', 'authenticatable_id'];

    protected $casts = [
        'last_used_at' => 'datetime',
        'expires_at'   => 'datetime',
    ];

    private bool $current = false;

    /**
     * Mark whether this is the browser making the current request. Set by
     * TrustedDeviceService::devices().
     */
    public function markCurrent(bool $current = true): static
    {
        $this->current = $current;

        return $this;
    }

    public function getIsCurrentAttribute(): bool
    {
        return $this->current;
    }
}
