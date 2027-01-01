<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Events;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Queue\SerializesModels;

/**
 * A user's password changed: by the user while signed in, or through a
 * password reset. Their other sessions and "remember me" devices have been
 * signed out (unless sessions.end_on_password_change is off).
 */
class PasswordChanged implements SecurityEvent
{
    use SerializesModels;

    public function __construct(
        public readonly Authenticatable $user,
    ) {}
}
