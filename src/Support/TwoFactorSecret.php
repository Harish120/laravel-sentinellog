<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Support;

use Harryes\SentinelLog\Contracts\TwoFactorAuthenticatable;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Log;

/**
 * Reads a user's 2FA secret, which apps usually store with Laravel's
 * "encrypted" cast.
 *
 * If the APP_KEY changed without the old key kept in APP_PREVIOUS_KEYS, the
 * secret can't be decrypted any more. Throwing then would break every sign-in
 * of that user, and the recovery-code step along with it. Instead the secret
 * is reported as stored but unreadable: 2FA stays required, authenticator
 * codes are refused, and recovery codes (stored as hashes) still work, so
 * the user can get in and set up 2FA again.
 */
final class TwoFactorSecret
{
    /** Returned when a secret is stored but can't be decrypted. */
    public const UNREADABLE = false;

    /**
     * The secret, null when the user has none, or UNREADABLE.
     */
    public static function of(TwoFactorAuthenticatable $user): string|false|null
    {
        try {
            return $user->getTwoFactorSecret();
        } catch (DecryptException) {
            $id = $user instanceof Authenticatable ? (string) $user->getAuthIdentifier() : 'unknown';

            // Checked on every request of that user: warn once an hour, not each time.
            if (! Cache::add('sentinel_2fa_secret_unreadable_' . hash('sha256', $user::class . '|' . $id), true, now()->addHour())) {
                return self::UNREADABLE;
            }

            Log::warning(
                "SentinelLog: the two-factor secret of user {$id} cannot be decrypted. Was APP_KEY changed "
                . 'without keeping the old key in APP_PREVIOUS_KEYS? Two-factor stays required: the user can '
                . 'sign in with a recovery code and set up two-factor again.'
            );

            return self::UNREADABLE;
        }
    }
}
