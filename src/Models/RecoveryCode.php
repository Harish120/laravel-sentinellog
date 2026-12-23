<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Models;

use Illuminate\Database\Eloquent\Model;

/**
 * An unused 2FA recovery code. Only its hash is stored, and the row is deleted
 * when the code is used.
 *
 * @property int    $id
 * @property int    $authenticatable_id
 * @property string $authenticatable_type
 * @property string $code_hash
 */
class RecoveryCode extends Model
{
    protected $table = 'sentinel_recovery_codes';

    protected $fillable = [
        'authenticatable_id',
        'authenticatable_type',
        'code_hash',
    ];

    protected $hidden = ['code_hash'];
}
