<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Services;

use Harryes\SentinelLog\Support\AuditLog;
use Harryes\SentinelLog\Contracts\TwoFactorAuthenticatable;
use Harryes\SentinelLog\Events\RecoveryCodeUsed;
use Harryes\SentinelLog\Support\SecurityEvents;
use Harryes\SentinelLog\Events\TwoFactorLockedOut;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\RecoveryCode;
use Harryes\SentinelLog\Support\AttemptCounter;
use Harryes\SentinelLog\Support\TwoFactorSecret;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use ParagonIE\ConstantTime\Base32;

class TwoFactorAuthenticationService
{
    /**
     * Session key recording WHICH user completed the 2FA challenge in this session.
     */
    public const VERIFIED_KEY = 'sentinel_log.2fa_verified';

    /**
     * The bare boolean flag earlier versions told apps to set. It is not tied
     * to a user, so on its own it let a 2FA pass from one account carry over to
     * another. It is still honoured for backward compatibility, but only after
     * being cleared on every login and bound to the current user.
     */
    public const LEGACY_VERIFIED_KEY = '2fa_verified';

    /**
     * Generate a new 2FA secret.
     */
    public function generateSecret(): string
    {
        // RFC 6238 recommends 160 bits of entropy for the shared secret.
        // random_bytes(20) gives 160 bits of cryptographically secure randomness
        // with a uniform byte distribution — Str::random() produces only alphanumeric
        // characters (~95 bits, skewed byte distribution) and is not suitable here.
        return Base32::encodeUpper(random_bytes(20));
    }

    /**
     * Generate a TOTP code for a secret.
     */
    public function generateCode(string $secret, ?int $timestamp = null): string
    {
        $secret = Base32::decodeUpper($secret);
        $timestamp = $timestamp ?? floor(time() / 30); // 30-second window

        $binary = pack('N*', 0) . pack('N*', $timestamp);
        $hash = hash_hmac('sha1', $binary, $secret, true);
        $offset = ord($hash[19]) & 0x0F;

        $code = (unpack('N', substr($hash, $offset, 4))[1] & 0x7FFFFFFF) % 1000000;

        return str_pad((string) $code, 6, '0', STR_PAD_LEFT);
    }

    /**
     * Verify a TOTP code against a secret.
     */
    public function verifyCode(string $secret, string $code, int $window = 1): bool
    {
        // Authenticator apps often display codes as "123 456".
        $code = preg_replace('/\s+/', '', $code) ?? '';

        if (preg_match('/^\d{6}$/', $code) !== 1) {
            return false;
        }

        $timestamp  = (int) floor(time() / 30);
        $secretHash = hash('sha256', $secret);

        for ($i = -$window; $i <= $window; $i++) {
            $step     = $timestamp + $i;
            $expected = $this->generateCode($secret, $step);

            if (hash_equals($expected, $code)) {
                // RFC 6238 §5.2: reject replayed codes within the same step window.
                // Cache::add() only succeeds for the first caller, so two parallel
                // submissions of the same code cannot both be accepted (a separate
                // has() check followed by put() could be raced).
                $replayKey = "sentinel_totp_used_{$secretHash}_{$step}";

                return Cache::add($replayKey, true, now()->addSeconds(($window * 2 + 1) * 30));
            }
        }

        return false;
    }

    /**
     * Verify a user's TOTP code with brute-force protection, and mark the
     * session as 2FA-verified for that user on success.
     *
     * Use this in your 2FA challenge route instead of verifyCode(). After
     * `two_factor.max_attempts` wrong codes in `two_factor.decay_minutes`, every
     * code is refused, correct ones included, until the lockout expires.
     * Without that, a 6-digit code can be brute-forced in hours.
     */
    public function attempt(TwoFactorAuthenticatable&Authenticatable $user, string $code): bool
    {
        return $this->attemptWith(
            $user,
            // An unreadable secret arrives as '' and can't match any code.
            fn (string $secret): bool => $secret !== '' && $this->verifyCode($secret, $code),
            '2fa_verified'
        );
    }

    /**
     * Pass the 2FA challenge with a recovery code instead of an authenticator
     * code. Each code works once. Wrong codes count towards the same limit as
     * attempt().
     */
    public function attemptRecoveryCode(TwoFactorAuthenticatable&Authenticatable $user, string $code): bool
    {
        $passed = $this->attemptWith(
            $user,
            fn (): bool => $this->useRecoveryCode($user, $code),
            '2fa_recovery_code_used'
        );

        if ($passed) {
            SecurityEvents::dispatch(new RecoveryCodeUsed($user, $this->remainingRecoveryCodes($user)));
        }

        return $passed;
    }

    /**
     * Create a new set of recovery codes, replacing any the user already has.
     *
     * Show the returned codes to the user straight away. Only their hashes are
     * stored, so they can't be shown again.
     *
     * @return list<string>
     */
    public function generateRecoveryCodes(Authenticatable $user, int $count = 8): array
    {
        $codes = [];

        for ($i = 0; $i < max(1, $count); $i++) {
            // 80 random bits: too many to guess, or to recover from a leaked hash.
            $codes[] = implode('-', str_split(Base32::encodeUpper(random_bytes(10)), 4));
        }

        DB::transaction(function () use ($user, $codes): void {
            $this->deleteRecoveryCodes($user);

            foreach ($codes as $code) {
                RecoveryCode::create([
                    'authenticatable_id'   => $user->getAuthIdentifier(),
                    'authenticatable_type' => get_class($user),
                    'code_hash'            => $this->hashRecoveryCode($code),
                ]);
            }
        });

        return $codes;
    }

    /**
     * How many unused recovery codes the user has left.
     */
    public function remainingRecoveryCodes(Authenticatable $user): int
    {
        return $this->recoveryCodes($user)->count();
    }

    /**
     * Delete the user's recovery codes. Call this when they turn 2FA off.
     */
    public function deleteRecoveryCodes(Authenticatable $user): void
    {
        $this->recoveryCodes($user)->delete();
    }

    /**
     * Run one 2FA check under the shared guess limit, and mark the session as
     * verified if it passes.
     *
     * @param callable(string): bool $check receives the user's 2FA secret, or
     *                                     '' when it is stored but can't be decrypted
     */
    protected function attemptWith(
        TwoFactorAuthenticatable&Authenticatable $user,
        callable $check,
        string $successEvent
    ): bool {
        $secret = TwoFactorSecret::of($user);

        if ($secret === null || $secret === '') {
            return false;
        }

        // Still 2FA, with a secret nobody can read: recovery codes must work.
        $secret = $secret === TwoFactorSecret::UNREADABLE ? '' : $secret;

        // Count the guess before checking it. Counting afterwards let every
        // request already in flight have its code checked, so sending guesses in
        // parallel got around the limit.
        if (
            $this->isLockedOut($user)
            || $this->countAttempt($user) > $this->maxAttempts()
        ) {
            $this->auditLockout($user);

            return false;
        }

        if ($check($secret)) {
            Cache::forget($this->throttleKey($user));
            Cache::forget($this->throttleKey($user) . '_until');
            $this->markVerified($user);
            $this->audit($user, $successEvent, true);

            return true;
        }

        $this->audit($user, '2fa_failed', false);

        return false;
    }

    /**
     * Whether the user has used up their 2FA attempts for now.
     */
    public function isLockedOut(Authenticatable $user): bool
    {
        return (int) Cache::get($this->throttleKey($user), 0) >= $this->maxAttempts();
    }

    /**
     * Seconds until a locked-out user may try again, for "try again in N
     * seconds" messages.
     */
    public function secondsUntilUnlocked(Authenticatable $user): int
    {
        return max(0, (int) Cache::get($this->throttleKey($user) . '_until', 0) - now()->getTimestamp());
    }

    /**
     * Record that THIS user passed the 2FA challenge in the current session.
     *
     * The session ID is regenerated because the session has just gained
     * privileges, the same reason Laravel regenerates it on login (session fixation).
     */
    public function markVerified(Authenticatable $user): void
    {
        session()->regenerate();
        $this->bindVerification($user);
    }

    /**
     * Whether the current session's 2FA verification belongs to this user.
     */
    public function isVerified(Authenticatable $user): bool
    {
        $verifiedFor = session()->get(self::VERIFIED_KEY);

        return is_string($verifiedFor) && hash_equals($this->identity($user), $verifiedFor);
    }

    /**
     * Accept a legacy `2fa_verified` flag set by an app built against an older
     * version, converting it into a verification bound to this user. Returns
     * whether the session is verified for this user after the upgrade.
     */
    public function upgradeLegacyVerification(Authenticatable $user): bool
    {
        if (session()->get(self::LEGACY_VERIFIED_KEY) === true) {
            $this->bindVerification($user);
        }

        return $this->isVerified($user);
    }

    /**
     * Forget any 2FA verification in the current session. Runs on every login
     * and logout, so a verification can never outlive the login it belongs to.
     */
    public function clearVerification(): void
    {
        session()->forget([self::VERIFIED_KEY, self::LEGACY_VERIFIED_KEY]);
    }

    /**
     * The otpauth:// URI that authenticator apps read. Render it as a QR code
     * (for example with bacon/bacon-qr-code) for the user to scan. The issuer
     * is the name the app shows; it defaults to your app's name.
     */
    public function getQrCodeUrl(string $secret, string $email, ?string $issuer = null): string
    {
        $issuer ??= (string) config('app.name', 'Laravel');

        // rawurlencode: authenticator apps show a "+" from urlencode literally.
        $label = rawurlencode("{$issuer}:{$email}");
        $params = http_build_query([
            'secret' => $secret,
            'issuer' => $issuer,
            'algorithm' => 'SHA1',
            'digits' => 6,
            'period' => 30,
        ], '', '&', PHP_QUERY_RFC3986);

        return "otpauth://totp/{$label}?{$params}";
    }

    /**
     * Check if two-factor authentication is properly set up. A secret that is
     * stored but can't be decrypted still counts: 2FA must not switch off
     * because the APP_KEY changed.
     */
    public function isSetup(TwoFactorAuthenticatable $user): bool
    {
        return $user->getTwoFactorEnabledAt() !== null &&
               TwoFactorSecret::of($user) !== null;
    }

    /**
     * Check if two-factor authentication is required.
     */
    public function isRequired(TwoFactorAuthenticatable $user): bool
    {
        return config('sentinel-log.two_factor.required', false);
    }

    /**
     * Use up a recovery code. The delete is the check: only one request can
     * delete a row, so parallel requests can't both use the same code.
     */
    protected function useRecoveryCode(Authenticatable $user, string $code): bool
    {
        return $this->recoveryCodes($user)
            ->where('code_hash', $this->hashRecoveryCode($code))
            ->delete() > 0;
    }

    /**
     * Hash a code the way it is stored, ignoring case, spaces and dashes.
     */
    protected function hashRecoveryCode(string $code): string
    {
        return hash('sha256', strtoupper(preg_replace('/[\s-]+/', '', $code) ?? ''));
    }

    /**
     * @return Builder<RecoveryCode>
     */
    protected function recoveryCodes(Authenticatable $user): Builder
    {
        return RecoveryCode::query()
            ->where('authenticatable_type', get_class($user))
            ->where('authenticatable_id', $user->getAuthIdentifier());
    }

    protected function bindVerification(Authenticatable $user): void
    {
        session()->put(self::VERIFIED_KEY, $this->identity($user));
        session()->forget(self::LEGACY_VERIFIED_KEY);
    }

    protected function identity(Authenticatable $user): string
    {
        return get_class($user) . '|' . $user->getAuthIdentifier();
    }

    protected function throttleKey(Authenticatable $user): string
    {
        return 'sentinel_2fa_attempts_' . hash('sha256', $this->identity($user));
    }

    protected function maxAttempts(): int
    {
        return max(1, (int) config('sentinel-log.two_factor.max_attempts', 5));
    }

    protected function decayMinutes(): int
    {
        return max(1, (int) config('sentinel-log.two_factor.decay_minutes', 15));
    }

    /**
     * Count a guess, and remember when its window ends for
     * secondsUntilUnlocked().
     */
    protected function countAttempt(Authenticatable $user): int
    {
        $key     = $this->throttleKey($user);
        $seconds = $this->decayMinutes() * 60;

        $attempts = AttemptCounter::hit($key, $seconds);

        if ($attempts === 1) {
            Cache::put($key . '_until', now()->getTimestamp() + $seconds, $seconds);
        }

        return $attempts;
    }

    /**
     * Log a lockout once, not for every code refused during it.
     */
    protected function auditLockout(Authenticatable $user): void
    {
        if (Cache::add(
            $this->throttleKey($user) . '_logged',
            true,
            $this->secondsUntilUnlocked($user) ?: $this->decayMinutes() * 60
        )) {
            $this->audit($user, '2fa_locked', false);
            SecurityEvents::dispatch(new TwoFactorLockedOut($user, $this->secondsUntilUnlocked($user)));
        }
    }

    protected function audit(Authenticatable $user, string $event, bool $successful): void
    {
        if (! AuditLog::enabled()) {
            return;
        }

        AuthenticationLog::create([
            'authenticatable_id'   => $user->getAuthIdentifier(),
            'authenticatable_type' => get_class($user),
            'session_id'           => app(SessionTrackingService::class)->currentTrackingId(),
            'event_name'           => $event,
            'ip_address'           => request()->ip(),
            'user_agent'           => request()->userAgent(),
            'is_successful'        => $successful,
            'event_at'             => now(),
        ]);
    }
}
