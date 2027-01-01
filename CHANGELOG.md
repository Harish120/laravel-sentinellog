# Changelog

Notable changes to this package. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). For versions before 1.2.0, see the [GitHub releases](https://github.com/Harish120/laravel-sentinellog/releases).

## [1.6.0] - 2027-01-01

A security release from an OWASP-based audit. Run `php artisan migrate` and read the [upgrade guide](UPGRADE.md#to-160-from-15x): a password change now signs out other devices and sends an email, IP blocks start shorter, and the logging switches no longer turn protections off.

### Security

- **A password change now signs out every other device.** Before, changing a password left other sessions and "remember me" logins signed in, so someone who had got into the account stayed in. Now the browser that changed the password stays signed in and every other session and remember-me login is signed out on its next request. A password reset signs out all of them. Turn it off with `sessions.end_on_password_change`.
- **Guessing one account's password from many IPs is now limited.** The limits were per IP, so a botnet could try `threshold` − 1 passwords from every IP it had. Now, after `account_threshold` (20) failures against one account from any IPs, the account is locked for 1 minute, and each further failure doubles the lock, up to `account_lock_minutes` (15). Browsers that have signed in to the account before are never locked, so attackers can't lock the owner out.
- **IP blocks now grow instead of lasting 24 hours at once.** The first block lasts `block_minutes` (15) and doubles with each new block of the same IP, up to `block_duration` hours. A shared office or carrier IP caught up in one burst is no longer locked out for a day.
- **Turning logging off no longer turns protections off.** With `enabled`, `events.failed` or `events.login` off, failed logins weren't counted, so brute force protection and IP blocks stopped, and logins skipped the IP block, account lock, session tracking and limit, and geo-fence checks. Someone who turned off logging, for example to cut down on stored personal data, lost those protections without knowing. The switches now only decide what is written.
- **Session IDs are no longer stored.** The authentication log, `sentinel_sessions`, `location_verifications` and the session data held raw session IDs, so anyone who could read the database or a backup could take over a session that was still open. They now hold an HMAC of the ID, keyed with the app key. A migration converts existing rows.
- **Outdated remember-me cookies are refused on Laravel 10–12.** Those versions don't check the password in the remember-me cookie, so a cookie from before a password change still signed the user in. Laravel 13 already refuses them.
- **Guesses sent in parallel are always counted, also on SQLite.** With the database cache store, parallel requests can find the database locked (SQLite, the default database of new Laravel apps) or hit a deadlock (MySQL, PostgreSQL). The count then failed with a server error, but the password had already been checked, so the guess was answered without being counted. In a test with 40 parallel guesses on SQLite, 21 went uncounted. The count is now tried again, and all 40 are counted.

### Changed

- **No session limit by default.** `sessions.max_active` was 5, so a user's sixth device was refused with a 403, and they couldn't sign in to sign out the others. It is now `null` (no limit); set it, or `SENTINEL_LOG_MAX_SESSIONS`, to keep a cap. Without a cap, logins also skip the query that counted sessions.
- "Verify" and "deny this login" links in new-location emails now last 24 hours (`location_verification.token_ttl`, was 30 minutes), so a user who reads the email later can still deny the login.
- "Deny this login" no longer tries to delete the session from the session store by its ID. It signs the session out through `TrackSessionActivity` on its next request, as it already did for the file and cookie drivers.
- With `enabled` off, nothing is written to the authentication log, including geo-fence blocks and location verify/deny entries, which were written before. Suspected session hijacking is still logged.
- Authenticator apps show your app's name (`app.name`) for new 2FA setups instead of "SentinelLog". `getQrCodeUrl()` also encodes spaces so apps don't show them as `+`.
- Times in alerts include the timezone, e.g. `Fri, 01 Jan 2027 10:53:54 UTC`.
- `sentinel-log:prune` deletes old log entries in batches of 1,000, and a migration adds indexes on `event_at` and `last_activity`, so pruning a large log doesn't scan the whole table or hold a long lock.

### Fixed

- **In apps with Sanctum (and other packages that change middleware while booting), the session middleware was silently dropped from the `web` group.** Laravel's HTTP kernel copies its own groups over the router's whenever its middleware changes, and Sanctum changes it while booting. Session revocation, "deny this login", stolen-cookie detection and the password-change sign-out didn't run. The middleware is now added through the kernel. It is also added to the `api` group, so SPAs signed in with Sanctum's session cookies are covered; token requests have no session and pass straight through.
- Laravel's `Auth::logoutOtherDevices()` (Jetstream's "Log Out Other Browser Sessions") re-hashes the same password. It was about to be reported as a password change, with an alert; it now signs out the other devices quietly.
- `php artisan migrate` no longer fails in apps that use Laravel Fortify (Jetstream and the starter kits too): the package leaves the `two_factor_secret` column to Fortify's migration when Fortify is installed.
- A failed login no longer checks the blocked-IP table twice.
- **A 2FA user whose secret can't be decrypted can still sign in with a recovery code.** After an `APP_KEY` change without the old key in `APP_PREVIOUS_KEYS`, the secret (stored with the `encrypted` cast) can't be read. Their sign-in failed with a server error, so the recovery-code step was never reached. Now 2FA stays required, authenticator codes are refused, recovery codes work, and a warning in the log names the cause.
- `sentinel-log:prune --days=abc` (or `9O`, `1.5`) no longer falls back to `prune.days` and deletes with it. It stops with an error, like `--days=0`.
- The new-location email says "Both links expire in 24 hours" instead of "1440 minutes", and signs off with the app name like the other alerts instead of "The Security Team".

### Added

- `AccountThrottled` has a new `acrossIps` property.
- `SessionReference::trackingId()`, to compute the stored form of a session ID.
- Set `SENTINEL_LOG_GEO_PROVIDER_URL` to empty to turn IP geolocation off, so no IP is sent to a third party.
- README: a complete User model setup, a 2FA setup that only turns 2FA on after the user confirms a code, notes for Fortify and Jetstream apps, and what geolocation sends where.
- README: keeping the authentication log trustworthy.
- "Your password was changed" alert (`notifications.password_changed`), on every notification channel.
- `PasswordChanged` event and `password_changed` audit log entry.
- `SessionTrackingService::passwordChanged()` for password changes made outside a web request.

## [1.5.0] - 2027-01-01

### Added

- **Trusted devices ("remember this device") for 2FA.** After passing the 2FA challenge, a user can trust their browser with `TrustedDeviceService::trust()`, and it skips the challenge for `two_factor.trusted_devices.days` (30 by default). The `sentinel-log.2fa` middleware handles the skip. `devices()`, `revoke()` and `revokeAll()` let users see and remove trusted devices. Each trusted browser gets a new HttpOnly cookie for that user, and only its hash is stored. Trust ends early when the user's password or 2FA secret changes, or when they deny a login in a location email. Run `php artisan migrate` to create its table.
- `DeviceTrusted` event, and `device_trusted` / `2fa_trusted_device` audit log entries.
- `sentinel-log:prune` also deletes expired trusted devices.
- README: a comparison with similar packages.

### Security

- **Signing a device out now also ends "remember me".** `revokeSession()`, `revokeOtherSessions()` and "deny this login" in a location email ended the session but not Laravel's remember-me cookie. A signed-out device that had ticked "remember me" could delete its session cookie and be signed straight back in. They now give the user a new remember token, as Laravel's logout does. Open sessions carry on, but no device stays remembered.
- **Events no longer put whole models in the queue.** All events use `SerializesModels`. Before, a queued listener stored the full models in the jobs table or Redis, including session IDs (`SessionHijacked`, `LocationLoginDenied`) and the user's password hash.
- "Deny this login" in a location email also removes the user's trusted devices.
- README: protect turning 2FA off and creating new recovery codes with `password.confirm`.

## [1.4.1] - 2026-12-23

### Fixed

- **Signing in on a second device is no longer reported as session hijacking.** At login the package compared the new session with the user's other recent sessions, and any difference in device or location sent the "session hijacking detected" alert, logged `hijacking_detected` and fired `SessionHijacked`. Being signed in on a laptop and a phone at once is normal, so this was a false alarm. Stolen session cookies are still caught on every request by device binding, and new devices still fire `NewDeviceDetected` and the new-device alert.

### Deprecated

- `SessionTrackingService::detectHijacking()`. The package no longer calls it. It will be removed in 2.0.

## [1.4.0] - 2026-12-23

### Added

- **Laravel events** for apps to react to: `AccountThrottled`, `IpBlocked`, `GeoFenceBlocked`, `TwoFactorLockedOut`, `RecoveryCodeUsed`, `NewDeviceDetected`, `SessionHijacked` and `LocationLoginDenied`. They all implement the `SecurityEvent` interface. See the README.
- **Active sessions:** `activeSessions()`, `revokeSession()` and `revokeOtherSessions()` on `SessionTrackingService`, for a page where users see their signed-in devices and sign out the others.
- `BruteForceProtectionService::checkBruteForce()` takes the user as an optional second argument.

## [1.3.0] - 2026-12-23

### Added

- **2FA recovery codes,** so users who lose their phone can still sign in: `generateRecoveryCodes()`, `attemptRecoveryCode()`, `remainingRecoveryCodes()` and `deleteRecoveryCodes()` on `TwoFactorAuthenticationService`. Each code works once, and wrong codes count towards the same limit as authenticator codes. Run `php artisan migrate` to create their table.
- `SECURITY.md`, explaining how to report a vulnerability privately.

### Changed

- Installs are smaller: tests and development files are no longer included in the package (98 KB instead of 2.4 MB).

## [1.2.0] - 2026-12-16

A security release. **Everyone on 1.1.0 or earlier should upgrade**, and apps that use 2FA also need a small code change. See [UPGRADE.md](UPGRADE.md).

### Security

- **2FA bypass:** a 2FA pass was not tied to a user, so someone with a stolen password could pass 2FA on their own account, log in as the victim in the same session and skip the victim's 2FA. Verification now belongs to one user and is cleared on logout or when another user logs in.
- **2FA guessing:** codes could be guessed without limit. The new `TwoFactorAuthenticationService::attempt()` limits wrong codes per user.
- **2FA `required`:** users whose model can't do 2FA were let through. They now get a 403.
- **Brute force lockouts:** five junk attempts blocked a whole IP for 24 hours, including everyone behind a shared one. Failures are now throttled per account and IP, with a separate, higher limit for blocking an IP. Counting is atomic, and IPv6 addresses are grouped by network.
- **Geo-fenced guesses** now count towards the brute-force limits.
- **Session lockouts and revocation:** stale session records could lock users out permanently, and "deny this login" did not end the attacker's session. Both are fixed for every session driver.
- **Session hijacking** is now checked on every request, not only at login, and on every guard.
- **Refused logins** are undone on the guard they used, and a login that can't be recorded no longer leaves the user signed in.
- **Malformed request headers** could cause an error that skipped brute-force counting. They are now cleaned before being stored.
- **Phishing links in alerts:** a crafted User-Agent could put a working link in a real security email or chat alert. Request values in alerts are now neutralised.
- **SSO tokens** are now strictly single-use, stored as hashes, and valid for 5 minutes by default instead of 24 hours.
- **Webhook SSRF:** webhook URLs set per user could reach internal addresses. They must now use HTTPS and resolve to public addresses. Redirects are never followed.
- **Secrets in logs and payloads:** webhook URLs, Telegram bot tokens, session IDs and device tokens are kept out of logs, alert payloads and serialized models.
- **Secrets at rest:** location verification tokens and device tokens are stored as hashes.
- **Geolocation:** a slow provider could tie up PHP workers on every login. Lookups now have short timeouts, remember failures and pause during an outage.

### Added

- `sentinel-log:prune` command for all cleanup, with `SENTINEL_LOG_PRUNE_ENABLED` and `SENTINEL_LOG_PRUNE_DAYS`.
- `sentinel-log.sessions` middleware, added to the `web` group by default.
- `TwoFactorAuthenticationService`: `attempt()`, `markVerified()`, `isVerified()`, `isLockedOut()` and `secondsUntilUnlocked()`.
- `SsoAuthenticationService::login()`.
- Config: `two_factor.max_attempts`, `two_factor.decay_minutes`, `sessions.track_activity`, `sessions.touch_interval`, `sessions.device_binding`, `sessions.binding_action`, `brute_force.ip_threshold`, `brute_force.ipv6_prefix`, `brute_force.allowlist`, `geo_fencing.block_unknown`, `sso.token_ttl_minutes`, `allowed_hosts` for webhook channels, and the geolocation timeout and outage settings.
- Support for Guzzle 8, which new Laravel 13 apps install.

### Changed

- `brute_force.threshold` now throttles one account from one IP with a 429. Blocking the whole IP is controlled by `brute_force.ip_threshold` (50 by default).
- The session hijacking alert payload has `session_ref` in place of `session_id`.
- Attempts refused because of a throttle or IP block no longer add log rows, and repeated geo-fence and 2FA lockout entries are logged once per window.
- Stored header values are capped at 512 characters.

### Fixed

- The 2FA secret column is now `TEXT`. An encrypted secret did not fit in the old `VARCHAR(255)` column.
- The 2FA middleware no longer redirects the setup and verify pages to themselves.
- A mail outage no longer makes logins fail.

### Deprecated

- `sso.token_lifetime` (hours). Use `sso.token_ttl_minutes`.

[1.6.0]: https://github.com/Harish120/laravel-sentinellog/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/Harish120/laravel-sentinellog/compare/v1.4.1...v1.5.0
[1.4.1]: https://github.com/Harish120/laravel-sentinellog/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/Harish120/laravel-sentinellog/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/Harish120/laravel-sentinellog/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/Harish120/laravel-sentinellog/compare/v1.1.0...v1.2.0
