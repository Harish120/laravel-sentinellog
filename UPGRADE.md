# Upgrade Guide

## To 1.6.0 from 1.5.x

Run `php artisan migrate`. It replaces the session IDs stored in the authentication log, `sentinel_sessions` and `location_verifications` with their keyed hash. On a large log it takes a while; running `php artisan sentinel-log:prune` first makes it quicker. Signed-in users stay signed in.

The same `migrate` adds two indexes used by `sentinel-log:prune`.

`TrackSessionActivity` is now also added to the `api` group, for SPAs signed in with Sanctum's session cookies. Requests with an API token have no session and pass straight through. If your app uses Sanctum, session revocation and "deny this login" may not have been running before (see the changelog); they do now.

There's no session limit by default any more (`sessions.max_active` was 5). If you published the config, it keeps the number you have. To keep a limit with the new default config, set `SENTINEL_LOG_MAX_SESSIONS=5`.

`getQrCodeUrl()` now names your app (`app.name`) instead of "SentinelLog" when you don't pass an issuer. Users who already set up 2FA keep the old name in their authenticator app, and their codes keep working. Pass `'SentinelLog'` as the third argument to keep the old name for new setups.

If your own code compares the package's `session_id` columns with Laravel's session ID (for example by joining the `sessions` table), compare with `SessionReference::trackingId($sessionId)` instead. The hash uses your app key, so after rotating the key, new entries no longer match old ones for the same session.

If you published the config, add these (the defaults apply when they're missing):

```php
'sessions' => [
    // ...
    'end_on_password_change' => env('SENTINEL_LOG_END_SESSIONS_ON_PASSWORD_CHANGE', true),
],

'notifications' => [
    // ...
    'password_changed' => ['enabled' => env('SENTINEL_LOG_NOTIFY_PASSWORD_CHANGED', true), 'channels' => ['mail']],
],

'location_verification' => [
    // ...
    'token_ttl' => 1440, // was 30
],

'brute_force' => [
    // ...
    'block_minutes' => env('SENTINEL_LOG_BRUTE_FORCE_BLOCK_MINUTES', 15),
    'account_threshold' => env('SENTINEL_LOG_BRUTE_FORCE_ACCOUNT_THRESHOLD', 20),
    'account_lock_minutes' => 15,
],
```

What changes for your users:

- Changing their password signs them out on their other devices, including "remember me" logins. The browser they changed it in stays signed in. A password reset signs them out everywhere.
- They get a "Your password was changed" email.

If your app already calls `revokeOtherSessions()` after a password change, you can remove that call; keeping it does no harm. To keep the old behaviour, set `SENTINEL_LOG_END_SESSIONS_ON_PASSWORD_CHANGE=false` and `SENTINEL_LOG_NOTIFY_PASSWORD_CHANGED=false`.

If you turned logging off (`SENTINEL_LOG_ENABLED=false`, `events.failed` or `events.login` false), the protections now run anyway: brute force protection, IP blocks, the geo-fence, session tracking and `sessions.max_active`. Before, those switches silently turned them off. If you used `SENTINEL_LOG_ENABLED=false` to switch the whole package off, also turn off what you don't want: `brute_force.enabled`, `geo_fencing.enabled`, `sessions.enabled`.

Brute force protection:

- An IP that reaches `ip_threshold` is now blocked for 15 minutes at first, not 24 hours. Each new block doubles, up to `block_duration`. For the old flat block, set `block_minutes` to `block_duration` × 60.
- An account that gets `account_threshold` failed logins from any number of IPs is locked for a short, growing time, except from browsers that have signed in to it before. This uses the audit log's successful logins, so a user who never signed in with the package installed has no known browser yet.

## To 1.5.0 from 1.4.x

Run `php artisan migrate`. It adds the `sentinel_trusted_devices` table.

No device is trusted until your app calls `TrustedDeviceService::trust()`. See the README. Trust ends by itself when a user's password or 2FA secret changes, so you don't need to revoke it on password changes.

Signing devices out (`revokeSession()`, `revokeOtherSessions()`, or "deny this login" in a location email) now also ends the user's "remember me" logins on every device, the current one included. Open sessions carry on; users are asked to sign in again when a session ends. Nothing to change in your code.

If you pass your own arguments to `EnforceTwoFactorAuthentication`'s constructor, it now takes an optional second one, `TrustedDeviceService`. Apps that let Laravel build the middleware need no change.

## To 1.4.1 from 1.4.0

No changes are needed. Users signed in on more than one device stop getting false "session hijacking detected" alerts, and `SessionHijacked` now fires only when a session cookie is used from another browser.

If your own code calls `SessionTrackingService::detectHijacking()`, it still works but is deprecated. It will be removed in 2.0.

## To 1.4.0 from 1.3.0

No changes are needed. There are no migrations or config changes.

The check for a new device now runs on every login, even with the new-device alert turned off, so the `NewDeviceDetected` event can fire. That adds one database query per login.

## To 1.3.0 from 1.2.0

Run `php artisan migrate`. It adds the table for 2FA recovery codes. Nothing else changes, and the codes are only used if you call the new methods (see the README).

## To 1.2.0 from 1.1.0 or earlier

### Every app

1. Update the package and run the migrations. One migration widens `users.two_factor_secret` to `TEXT`.

   ```bash
   composer update harryes/laravel-sentinellog
   php artisan migrate
   ```

   If your 2FA columns are on a table other than `users`, widen `two_factor_secret` on that table yourself.

2. If you published `config/sentinel-log.php`, compare it with the [current version](config/sentinel-log.php). Missing settings inside `sessions`, `brute_force`, `two_factor` and the other groups fall back to safe defaults, with **two exceptions to fix by hand**:

   - Replace `'token_lifetime' => 24` in `sso` with `'token_ttl_minutes' => 5`. Otherwise SSO tokens stay valid for 24 hours.
   - If users can set their own Slack or Discord webhook URL, add `allowed_hosts` to those channels. Without it, any public host is accepted.

3. If your app caches config, run `php artisan config:cache` again.

4. Schedule the cleanup command. It deletes logs older than `prune.days` (30 by default), so set that first if you need to keep them longer.

   ```php
   Schedule::command('sentinel-log:prune')->daily();
   ```

### If you use 2FA

**Change your verify route.** The update fixes the bypass between accounts by itself, but guesses are only limited if you call `attempt()`:

```php
// Before
if ($service->verifyCode($user->two_factor_secret, $code)) {
    session(['2fa_verified' => true]);
}

// After
if ($service->attempt($user, $code)) {
    // verified
}
```

- If you check the code *before* `Auth::login()`, use `attempt()` or `markVerified($user)`. The old `2fa_verified` flag is cleared at login.
- With `two_factor.required` on, users whose model does not implement `TwoFactorAuthenticatable` now get a 403. Apply the middleware only to the user types that use 2FA.

### If you use SSO

- Tokens issued before the upgrade stop working. Issue new ones.
- The login listener no longer reads `sso_token` from the request. Call `SsoAuthenticationService::login()` or `validateToken()`.

### If you read SentinelLog data in your own code

- **Hijacking alerts** (custom webhooks and the `notifications` table) contain `session_ref` instead of `session_id`. It is a stable reference, not the session ID.
- **Models converted to JSON or arrays** no longer include `session_id`, the device token or location verification tokens. They can still be read in PHP, and `makeVisible('session_id')` brings the session ID back.
- **Location verification tokens** are stored as hashes. If you send `NewLocationLogin` yourself, pass the record you just created, because the link can't be built from one loaded from the database.
- **Log counts will drop** for `failed`, `geo_fence_blocked` and `2fa_locked`, because repeats are no longer logged one by one. Check any dashboards or alerts built on them.

### Behaviour to expect

- **Brute force:** after 5 failures, that account is throttled from that IP with a 429. The whole IP is blocked with a 403 after 50. Behind a proxy or load balancer, [configure trusted proxies](https://laravel.com/docs/requests#configuring-trusted-proxies), or all visitors count as one IP.
- **Cache:** the limits rely on your cache store. Use Redis, Memcached or the database in production. The file store can let a few extra parallel guesses through.
- **Hijacked sessions are logged out.** A session used without its device cookie is ended and the user is alerted. Set `sessions.binding_action` to `notify` to only alert. Sessions from before the upgrade are not checked until the next login.
- **Revoked sessions are logged out** on their next request by middleware in the `web` group. For routes outside that group, add `sentinel-log.sessions`.
- **A login fails if it can't be recorded**, for example when the log table is missing, so that no one is signed in untracked.
- **Per-user webhook URLs** must use HTTPS and a public address. URLs in your config file are not restricted.
