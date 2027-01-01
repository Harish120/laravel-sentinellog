# Laravel SentinelLog

[![Latest Version](https://img.shields.io/packagist/v/harryes/laravel-sentinellog.svg)](https://packagist.org/packages/harryes/laravel-sentinellog)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PHP Version](https://img.shields.io/badge/PHP-8.2%20%7C%208.3%20%7C%208.4%20%7C%208.5-blue)](https://php.net)
[![Laravel Version](https://img.shields.io/badge/Laravel-10.x%20%7C%2011.x%20%7C%2012.x%20%7C%2013.x-blue)](https://laravel.com)
[![CI](https://github.com/Harish120/laravel-sentinellog/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Harish120/laravel-sentinellog/actions/workflows/ci.yml)

**Laravel SentinelLog** is one package for Laravel login security. It logs every sign-in, spots the strange ones, stops the common attacks, and tells you and your users when something looks wrong, from the login form through the session that follows.

Without it, that usually means one package for the login log, another for alerts, and your own code for 2FA, IP blocking and sessions. SentinelLog does all of it in one install, on Laravel 10 to 13.

## Features

**It notices**
- **Login history**: every sign-in, sign-out and failed attempt, with the device and location.
- **Alerts**: new device, new location, repeated failures, password changes and stolen sessions, by mail, Slack, Discord, Microsoft Teams, Telegram or your own webhook.
- **New location verification**: a sign-in from a new place emails the user a "this wasn't me" link that ends that session.

**It stops attacks**
- **Brute force protection**: throttles wrong passwords per account + IP, so colleagues on the same network aren't locked out. Also catches guessing spread over many IPs without letting attackers lock the owner out.
- **IP blocking**: blocks an IP that fails against many accounts (password spraying), for 15 minutes at first and longer each time it comes back.
- **Geo-fencing**: allows sign-ins only from the countries you list.

**It protects the session after sign-in**
- **Active sessions**: users sign out one device or all the others, which also ends "remember me" there.
- **Sign-out on password change**: changing or resetting a password signs out every other device, "remember me" included, and emails the user.
- **Session limits** (optional): caps how many devices a user can be signed in on.
- **Stolen-cookie detection**: catches a session cookie used from another device on its next request and ends the session.

**It adds 2FA if you need it** (optional; keep Fortify or Jetstream if you use them)
- **TOTP 2FA** for any authenticator app, with one-time recovery codes and lockout after repeated wrong codes.
- **Trusted devices**: "don't ask again on this browser for 30 days."

**It fits your app**
- **Laravel events** for every security event, so you can add your own response.
- **Single Sign-On (SSO)**: short-lived tokens for signing in across your apps.

## How it compares

SentinelLog puts login monitoring, login protection and session security in one package. Other packages are excellent at parts of this, and some do things SentinelLog doesn't:

| | SentinelLog | [rappasoft/laravel-authentication-log](https://github.com/rappasoft/laravel-authentication-log) | [spatie/laravel-suspicious-login](https://github.com/spatie/laravel-suspicious-login) | [laravel/fortify](https://laravel.com/docs/fortify) |
|---|---|---|---|---|
| Login history | ✓ logins, logouts, failures | ✓ logins, logouts, failures | ✓ login attempts | — |
| New-device alerts | ✓ | ✓ | ✓ part of a risk score | — |
| New-location alerts | ✓ with a "this wasn't me" link that ends the session | Detects rapid location changes | ✓ part of a risk score | — |
| Failed-login alerts | ✓ | ✓ | — | — |
| Throttles wrong passwords per account + IP | ✓ | — | — | ✓ |
| Blocks an IP that tries many accounts | ✓ | — | — | — |
| Country allow-list | ✓ at login and on routes | — | ✓ at login | — |
| Blocks logins by risk score | — | — | ✓ | — |
| TOTP 2FA with recovery codes | ✓ | — | — | ✓ |
| Active sessions: sign out one device or all others | ✓ | ✓ | — | — |
| Limits sessions per user | ✓ | — | — | — |
| Catches a stolen session cookie on its next request | ✓ | — | — | — |
| Trusted devices | ✓ skip the 2FA challenge | ✓ required for sensitive actions | — | — |
| Login statistics and CSV/JSON export | — | ✓ | — | — |
| Alert channels | Mail, Slack, Discord, Teams, Telegram, webhook | Mail, Slack, SMS, webhooks | Mail | — |
| Laravel events for your own actions | ✓ | Webhooks | ✓ | — |
| Laravel versions | 10–13 | 11–13 | 11–13 (PHP 8.4+) | 12–13 |

✓ = included. — = not covered by the package's README or docs. Based on each package's documentation in January 2027; check their docs for changes since.

**When to pick which:**

- **You use Fortify, Breeze or Jetstream for sign-in and 2FA.** Keep it. Add SentinelLog for what those don't cover: new-device and new-location alerts, IP blocking, session limits, the active-sessions page and stolen-cookie detection. SentinelLog's own 2FA is optional.
- **You want detailed login history with statistics and export.** rappasoft/laravel-authentication-log is the most widely used and does this well.
- **You want flexible, score-based decisions about suspicious logins.** spatie/laravel-suspicious-login lets you weigh each signal and choose what happens at each risk level.
- **You want one package that detects, blocks and alerts, including on sessions after sign-in.** That's what SentinelLog is for.

## Demo Project

Want to see Laravel SentinelLog in action? Check out our demo project:

### [Laravel SentinelLog Demo](https://github.com/Harish120/sentinel-test)

This demo project showcases:
- Complete authentication system with SentinelLog integration
- Real-world implementation of all features
- Best practices for configuration and usage
- Example of custom notifications and event handling
- Interactive UI for testing various security features

To run the demo locally:
```bash
git clone https://github.com/Harish120/sentinel-test.git
cd sentinel-test
composer install
cp .env.example .env
php artisan key:generate
php artisan migrate
php artisan db:seed
php artisan serve
```

Visit `http://localhost:8000` to explore the demo.

## Installation

### Prerequisites
- PHP 8.2, 8.3, 8.4, or 8.5
- Laravel 10.x, 11.x, 12.x, or 13.x
- Composer

### Steps

1. **Install the Package**
```bash
  composer require harryes/laravel-sentinellog
```

2. **Publish Configuration**
```bash
  php artisan vendor:publish --tag=sentinel-log-config
```

2a. *(Optional)* **Publish Views** — only if you want to **customise** the verify/deny confirmation pages:
```bash
  php artisan vendor:publish --tag=sentinel-log-views
```
This copies the Blade templates to `resources/views/sentinel-log/location/`.

> **Do not publish unless you intend to customise.** The package serves the confirmation pages automatically via `loadViewsFrom()` — no publishing step is required for them to work. Publishing a copy you never edit will silently shadow future package view updates.

3. **Run Migrations**
```bash
  php artisan migrate
```

4. **Set up the User Model**

Logging, brute force protection, sessions and alerts work without changing the model. Add the trait to give users an `authenticationLogs()` relation, and the contracts for the features you use:

```php
    use DateTimeInterface;
    use Harryes\SentinelLog\Contracts\NotifiableWithFailedAttempt;
    use Harryes\SentinelLog\Contracts\TwoFactorAuthenticatable;
    use Harryes\SentinelLog\Traits\NotifiesAuthenticationEvents;

    class User extends Authenticatable implements
        NotifiableWithFailedAttempt, // alerts after repeated failed logins
        TwoFactorAuthenticatable     // SentinelLog's 2FA; leave out if you don't use it
    {
        use Notifiable, NotifiesAuthenticationEvents;

        protected $casts = [
            'two_factor_enabled_at' => 'datetime',
            'two_factor_secret'     => 'encrypted', // encrypts the TOTP secret at rest
        ];

        public function getTwoFactorSecret(): ?string
        {
            return $this->two_factor_secret;
        }

        public function getTwoFactorEnabledAt(): ?DateTimeInterface
        {
            return $this->two_factor_enabled_at;
        }
    }
```

Keep the 2FA columns out of `$fillable`: the package never mass-assigns them, and it stops a form from setting someone's 2FA secret. Save them with `forceFill()`, as in [2FA Setup](#2fa-setup).

> **Using Laravel Fortify, Jetstream or a starter kit with 2FA?** Keep using their 2FA and leave out `TwoFactorAuthenticatable`; everything else in SentinelLog works alongside it. SentinelLog's migration leaves the `two_factor_secret` column to Fortify when Fortify is installed. If you install Fortify **after** SentinelLog's migrations have run, Fortify's migration fails with "duplicate column name: two_factor_secret": delete the `two_factor_secret` lines from Fortify's published migration, since the column is already there.

> **Security:** Use the `encrypted` cast. It encrypts the 2FA secret with your `APP_KEY`, so a database dump does not expose TOTP secrets. An encrypted secret is 256 characters, so the package's migration creates a `TEXT` column. Installs that ran an earlier version had `VARCHAR(255)`, which rejects or truncates encrypted secrets; run `php artisan migrate` to widen it. If you already have plaintext secrets, adding the cast makes them unreadable (Laravel throws a `DecryptException`). Re-encrypt them once, before you deploy the cast, for example: `User::whereNotNull('two_factor_secret')->each(fn ($u) => DB::table('users')->where('id', $u->id)->update(['two_factor_secret' => encrypt($u->getRawOriginal('two_factor_secret'), false)]));`

> **Changing `APP_KEY`?** Put the old key in `APP_PREVIOUS_KEYS` (Laravel 11+) so existing 2FA secrets and sessions keep working. Trusted devices ask for a code once more after the change. Without the old key, the secrets can't be decrypted: 2FA stays required, authenticator codes are refused, and users sign in with a recovery code and set up 2FA again. The package logs a warning naming the cause.

## Upgrading

Read the [upgrade guide](UPGRADE.md) before updating, and run `php artisan migrate` after. 1.6.0 and 1.2.0 are security releases that change some defaults. The [changelog](CHANGELOG.md) lists what changed.

## Configuration

Edit `config/sentinel-log.php` to customize the package. Key options:

### General Settings
```php
    'enabled' => true,
    'events' => ['login' => true, 'logout' => true, 'failed' => true],
    'table_name' => 'authentication_logs',
```

`enabled` and `events` control writing the authentication log, nothing else. Brute force protection, IP blocks, the geo-fence, session tracking and limits, and the password-change sign-out keep working with them off; each has its own switch.

A few features learn from the log, so they need it:

- New-device alerts, new-location verification and the `NewDeviceDetected` event compare each login with the logged ones, so they need `enabled` and `events.login`. With login logging off they don't run.
- Browsers that have signed in before are exempt from the [per-account lock](#brute-force-protection). They're recognised from logged logins, so with login logging off every browser waits for the lock to end.
- The failed-login alert counts logged failures, so it needs `events.failed`.
- A suspected session hijacking is always logged, because the `SessionHijacked` event and its alert carry the log entry.

### Notifications
```php
    'new_device'        => ['enabled' => true, 'channels' => ['mail'], 'threshold' => 1],
    'failed_attempt'    => ['enabled' => true, 'channels' => ['mail'], 'threshold' => 3, 'window' => 60],
    'session_hijacking' => ['enabled' => true, 'channels' => ['mail']],
    'password_changed'  => ['enabled' => true, 'channels' => ['mail']],
```

To also persist notifications to the database, add `'database'` to the channels array for any notification. Your `users` table must have the `notifications` table from `php artisan notifications:table`.

```php
    'new_device' => ['enabled' => true, 'channels' => ['mail', 'database']],
```

> **Note:** The `NewLocationLogin` database payload stores `verification_id` (the record's primary key) rather than the raw token, so the verify/deny URLs cannot be reconstructed from the notifications table.

### Optional Chat Channels (Slack, Discord, Microsoft Teams, Telegram, custom webhook)

Mail is the default and it keeps working with zero setup. If your team also watches a Slack, Discord, or Teams channel, or you run alerts through a Telegram bot, you can send the same alerts there too. None of this needs an extra composer package, they all just take a plain HTTP POST, so turning any of them on will not add new dependencies to your app.

Add the channel name to whichever notification's `channels` array you want, and fill in its settings:

```php
    'notifications' => [
        'new_device'        => ['enabled' => true, 'channels' => ['mail', 'slack']],
        'failed_attempt'    => ['enabled' => true, 'channels' => ['mail', 'slack', 'discord']],
        'session_hijacking' => ['enabled' => true, 'channels' => ['mail', 'teams', 'telegram']],
    ],

    'channels' => [
        'slack' => [
            'webhook_url' => env('SENTINEL_LOG_SLACK_WEBHOOK_URL'),
        ],
        'discord' => [
            'webhook_url' => env('SENTINEL_LOG_DISCORD_WEBHOOK_URL'),
        ],
        'teams' => [
            'webhook_url' => env('SENTINEL_LOG_TEAMS_WEBHOOK_URL'),
        ],
        'telegram' => [
            'bot_token' => env('SENTINEL_LOG_TELEGRAM_BOT_TOKEN'),
            'chat_id' => env('SENTINEL_LOG_TELEGRAM_CHAT_ID'),
        ],
        'webhook' => [
            'webhook_url' => env('SENTINEL_LOG_WEBHOOK_URL'),
        ],
    ],
```

How to set each one up:

- **Slack**: create an [incoming webhook](https://api.slack.com/messaging/webhooks) for the channel you want alerts in.
- **Discord**: open the channel's settings, go to Integrations, and create a webhook there.
- **Microsoft Teams**: add an Incoming Webhook connector to the channel and copy its URL.
- **Telegram**: message [@BotFather](https://t.me/BotFather) to create a bot and get a token, message your bot once, then visit `https://api.telegram.org/bot<token>/getUpdates` to read back the chat id.
- **Custom webhook** (`'webhook'`): a catch-all for anything else, PagerDuty, Zapier, n8n, or your own endpoint. It posts the notification's normal `toArray()` payload, the same data the `database` channel stores, so you get structured JSON rather than a chat message.

If a channel is turned on but not fully configured (no webhook URL, or no bot token), the package logs a warning and moves on. It will never throw an error or stop a login from working. The same goes for a webhook that is down or times out, so a broken Slack or Teams integration can never take your login flow down with it.

You can also point different users at different destinations by adding `routeNotificationForSlack()`, `routeNotificationForDiscord()`, `routeNotificationForTeams()`, or `routeNotificationForTelegram()` to your notifiable model, the same way you would for `routeNotificationForMail()`. For Telegram this should return the chat id, for the others a webhook URL. That value takes priority over the config setting.

> **Per-user destinations are validated.** URLs returned by `routeNotificationForSlack()`, `routeNotificationForDiscord()`, `routeNotificationForTeams()` or `routeNotificationForWebhook()` often come from user input. Before anything is sent there, the URL must:
> - use `https`, with no embedded credentials;
> - resolve **only** to public IP addresses, so private networks, `localhost` and the cloud metadata address `169.254.169.254` are refused;
> - match the channel's `allowed_hosts` when that is set. Defaults: `hooks.slack.com` for Slack, `discord.com` for Discord; any public host for Teams and the custom webhook.
>
> The connection is pinned to the checked IP, and redirects are never followed, so the URL can't be swapped or bounced afterwards. Refused URLs are logged by host only. URLs you put in config (`webhook_url`) are trusted as-is.
>
> **Webhook secrets stay out of logs.** A webhook URL is a credential (anyone with it can post to your channel), and the Telegram URL contains your bot token. Delivery errors are logged with the host only.

> **Session IDs are never stored.** A session ID is enough to take over that session while it is open. The package's tables and the session data only hold a keyed hash of it (an HMAC with your app key), so a leaked database or backup holds no session IDs. Alert payloads (custom webhooks and the `notifications` table) carry a `session_ref` instead: a stable, non-reversible reference. You can compute the same value for your own records with `Harryes\SentinelLog\Support\SessionReference::for($log->session_id)`. The package models (`AuthenticationLog`, `SentinelSession`, `LocationVerification`) also leave `session_id`, the device token and the trust/deny link token out of `toArray()` and `toJson()`, so a "recent logins" page cannot leak them to the browser. The attributes are still readable in PHP; call `makeVisible('session_id')` to serialize the ID on purpose.

> **Alert content is sanitised.** Alerts quote data that attackers control. Anyone can trigger a failed-login email to any address, with any User-Agent they like. So every alert, on every channel:
> - describes the device with a fixed label such as "Chrome on Windows", never the raw User-Agent (the full User-Agent stays in the audit log);
> - escapes link, formatting and mention syntax for each channel (Markdown for mail, Discord and Teams; `<!channel>`-style for Slack);
> - neutralises URLs (`hxxps[://]example[.]com`) so mail and chat apps don't make them clickable.
>
> Discord messages are sent with `allowed_mentions` turned off, so they can never ping `@everyone`. If you write your own notifications from `AuthenticationLog` data, use `Harryes\SentinelLog\Support\NotificationFormatter` the same way.

Want a channel that is not here yet? Open an issue or a PR, the channel classes in `src/Channels` are built so a new one is just a small subclass.

### Two-Factor Authentication (2FA)
```php
    'two_factor' => [
        'enabled'     => false,
        'required'    => false, // when true, all TwoFactorAuthenticatable users must complete 2FA setup
        'middleware'  => 'sentinel-log.2fa',
        'setup_route' => 'two-factor.setup',
        'verify_route'  => 'two-factor.verify',
        'max_attempts'  => 5,  // wrong codes per user before attempt() locks out
        'decay_minutes' => 15, // length of that lockout window
        'trusted_devices' => [
            'enabled' => true, // nothing is trusted unless your app calls trust()
            'days'    => 30,   // how long a trusted browser skips the challenge
        ],
    ],
```

- `enabled` — registers the `sentinel-log.2fa` middleware alias so you can apply it to routes
- `required` — when `true`, the middleware redirects **any** user who has not set up 2FA to the setup route; when `false` (default), only users who have already set up 2FA are prompted to verify. With `required` on, a signed-in user whose model does not implement `TwoFactorAuthenticatable` is refused with a 403 (and the misconfiguration is reported), rather than let through. If only some of your user types use 2FA, apply the middleware only to their routes or guard.
- The middleware can wrap your whole app, including the setup and verify pages: it never redirects a request to the page it is already on, or to that page's sub-routes (for example a `two-factor.verify.store` POST that submits the code).
- `max_attempts` / `decay_minutes` — brute-force protection for the 2FA challenge. After `max_attempts` wrong codes, `attempt()` refuses every code, correct ones included, until the window passes.
- `trusted_devices` — "remember this device". See [Trusted devices](#trusted-devices-remember-this-device). Setting `days` to `0` or `enabled` to `false` turns it off, and existing trust is ignored.

> **Important:** The package does not register a `two-factor.setup` route — you must define it in your own application. If your route has a different name, set `setup_route` to match or use the `SENTINEL_LOG_2FA_SETUP_ROUTE` env variable.

### Sessions
```php
    'sessions' => [
        'enabled'        => true,
        'max_active'     => null, // most devices per user; null for no limit
        'track_activity' => true, // add the TrackSessionActivity middleware to the `web` group
        'touch_interval' => 60,   // seconds between last_activity writes per session
        'device_binding' => true,     // detect stolen session cookies on every request
        'binding_action' => 'logout', // or 'notify' to alert without logging out
        'end_on_password_change' => true, // sign out other devices when the password changes
    ],
```

- There is no session limit by default. Set `max_active` (or `SENTINEL_LOG_MAX_SESSIONS`) to cap how many devices a user can be signed in on. A sign-in over the cap is refused with a 403 until one of their sessions ends, so pick a number that covers a laptop, a phone, a work computer and a private window or two, and tell users why they were refused.
- Only sessions active within your `session.lifetime` count toward `max_active`. A browser that was closed without logging out stops holding a slot once its session expires.
- Each login is tracked under a keyed hash of the session ID it had at login time, and that hash is kept in the session data. Logout and revocation therefore still find the right record after your login controller calls `$request->session()->regenerate()`, as Breeze, Fortify and Jetstream all do.
- The `TrackSessionActivity` middleware refreshes `last_activity` and logs out sessions that have been revoked, for example through "deny this login". If you set `track_activity` to `false`, apply the `sentinel-log.sessions` middleware alias to your authenticated routes yourself, or revocation will not take effect.
- **Hijacking is detected after login, not only at it.** Each session is bound to the long-lived, HttpOnly device cookie it logged in with. If the session cookie turns up in a browser without that device cookie, or with a different one, the request is logged as `hijacking_detected` and the user is alerted (once per session). With `binding_action` set to `logout`, the default, the session is also revoked everywhere, including the real user's copy, so they sign in again with a fresh session. A brand-new browser is not challenged before its device cookie has arrived. The device cookie follows your `session.domain`, `session.path` and `session.same_site` settings, so it is sent wherever the session cookie is.
- **Several guards in one browser are tracked separately.** Logging out of one guard, or having its login revoked, leaves logins on other guards signed in and protected. A stolen session cookie exposes all of them, so hijacking detection ends them all and alerts each user.

#### Active sessions page

Let users see where they're signed in and sign out other devices:

```php
use Harryes\SentinelLog\Services\SessionTrackingService;

Route::get('/sessions', fn (SessionTrackingService $sessions) => view('sessions', [
    'sessions' => $sessions->activeSessions(auth()->user()),
]))->middleware('auth');

Route::delete('/sessions/{reference}', function (string $reference, SessionTrackingService $sessions) {
    $sessions->revokeSession(auth()->user(), $reference);

    return back();
})->middleware(['auth', 'password.confirm']);

Route::delete('/sessions', function (SessionTrackingService $sessions) {
    $sessions->revokeOtherSessions(auth()->user());

    return back();
})->middleware(['auth', 'password.confirm']);
```

Each session has `device` (e.g. "Firefox on MacOS"), `ip_address`, `location`, `last_activity`, `is_current` and `reference`. Use `reference` to identify a session in links and forms: unlike the session ID, it can't be used to take over the session.

- A signed-out session is logged out on its next request, with any session driver. This needs the `TrackSessionActivity` middleware, which runs on the `web` group by default.
- `revokeSession()` only works on that user's own sessions, and returns `false` otherwise.
- `revokeOtherSessions()` keeps every login in the current browser.
- Both also end the user's "remember me" logins, so a signed-out device can't sign itself back in with its remember-me cookie. Open sessions carry on, the current one included, but no device is remembered once its session ends. `revokeOtherSessions()` does this even when no session was open elsewhere, because an idle remembered device has no session to list.
- Consider Laravel's `password.confirm` middleware on these routes, as above, so someone at an unlocked computer can't sign the owner out of everything.
- If a user thinks someone else got in, the fix is to **change their password**. That signs out every other device, as described below.

#### When the password changes

With `end_on_password_change` on (the default), a password change signs the user out everywhere else:

- The browser that changed the password stays signed in. Every other session, and every "remember me" login, is signed out on its next request.
- A password reset (Laravel's `PasswordReset` event) signs out every session, because the user wasn't signed in when they reset it.
- The user gets a "Your password was changed" alert (`notifications.password_changed`), a `password_changed` audit log entry is written, and the `PasswordChanged` event fires. The alert is sent once per change.
- Your app doesn't need to call anything when users change their own password in the browser, or in an SPA signed in with Sanctum's session cookies. The `TrackSessionActivity` middleware notices the new password at the end of the request that changed it.
- A password changed anywhere else (an API request with a token, an admin changing someone's password, a console command) still signs that user's sessions out on their next request. To send the alert and write the log entry, call `SessionTrackingService::passwordChanged($user)` after saving it.
- Laravel's `Auth::logoutOtherDevices()` (Jetstream's "Log Out Other Browser Sessions") re-hashes the same password. It is not reported as a change; the package signs out the other devices, "remember me" included, with no alert.
- API tokens (Sanctum personal access tokens, Passport) aren't sessions, so they keep working after a password change. Delete them in your password change flow if they should stop, e.g. `$user->tokens()->delete()`.
- Sessions only store an HMAC of the password hash, never the hash itself.
- Sessions that were open before you upgraded are kept; they are checked from their next request on.
- When Laravel rehashes a password on login (for example after you raise the bcrypt rounds), that counts as a change too, and other devices are signed out.

Set `end_on_password_change` to `false` (or `SENTINEL_LOG_END_SESSIONS_ON_PASSWORD_CHANGE=false`) to keep other sessions. The alert is still sent unless you turn it off.

### Brute Force Protection
```php
    'brute_force' => [
        'enabled'        => true,
        'threshold'      => 5,   // failures per account + IP before that account is throttled (429)
        'window'         => 15,  // minutes
        'ip_threshold'   => 50,  // failures per IP across all accounts before the IP is blocked (403)
        'block_minutes'  => 15,  // first IP block; doubles on each repeat
        'block_duration' => 24,  // hours: the longest IP block
        'account_threshold'    => 20, // failures per account across all IPs before it is locked (429)
        'account_lock_minutes' => 15, // the longest account lock
        'ipv6_prefix'    => 64,  // IPv6 clients are counted per network, not per address
        'allowlist'      => [],  // IPs / CIDRs that are never IP-blocked, e.g. ['203.0.113.0/24']
    ],
```

There are three layers of protection:

- **Per account + IP**: after `threshold` failures against one account from one IP, that account is throttled from that IP for the rest of the window, even if the correct password is then supplied. Other users on the same IP (an office, a university, a mobile carrier) are unaffected, so nobody can lock everyone out by typing junk credentials.
- **Per IP**: after `ip_threshold` failures across any accounts, the IP is blocked. This catches password spraying. The first block lasts `block_minutes`, and each new block of the same IP doubles it, up to `block_duration` hours (15 minutes, 30, 1 hour, 2 hours… by default). An office or carrier IP caught up in one burst is let back in soon, while an IP that keeps attacking is soon blocked for a day. An IP that stays clean for `block_duration` hours after a block starts again from `block_minutes`. A successful login does **not** reset the counter, so an attacker can't reset it by logging into an account of their own. For a flat block, set `block_minutes` to `block_duration` × 60.
- **Per account, across all IPs**: after `account_threshold` failures against one account within the window, from any number of IPs, the account is locked for 1 minute. Each further failure locks it again for twice as long (2 minutes, 4, 8…), up to `account_lock_minutes`. This catches guessing spread over many IPs (a botnet), which never trips the first two layers: it slows such an attacker to a few guesses an hour. While the account is locked, right and wrong passwords get the same 429, so the lock can't be used to test passwords.
  - Browsers that have signed in to the account before are never locked, going by the package's device cookie, so an attacker can't lock the owner out of the devices they use. A new browser, or one with cleared cookies, has to wait for the lock to end.
  - The lock series is forgotten after a day without a new lock.
  - It applies to allowlisted IPs too, and to usernames that don't exist.

**Use the Redis, Memcached or database cache store in production.** Their counters are atomic. The `file` store's counters are not atomic, so an attacker sending guesses in parallel can get several more than `threshold` through before the throttle applies. The `array` and `null` stores keep nothing between requests, so with them:

- the brute force limits and the 2FA lockout never trigger;
- a 2FA code can be used again within its 30 seconds;
- a revoked or signed-out device keeps working until the next session check, up to `sessions.touch_interval` seconds (60 by default), instead of being signed out on its next request.

On SQLite (the default database of new Laravel apps) the database cache store works too. Parallel requests can find the database locked for a moment, and the package tries the count again instead of failing the request.

> **Behind a load balancer, CDN or reverse proxy?** Brute force protection, geo-fencing and the audit log all rely on `$request->ip()`. You **must** configure Laravel's [trusted proxies](https://laravel.com/docs/requests#configuring-trusted-proxies) correctly:
> - **Not configured:** every visitor appears to come from the proxy's IP. All users then share one counter, and a handful of failed logins can block the whole site.
> - **Trusting `*` while the app is also reachable directly:** anyone can forge `X-Forwarded-For`. They can then escape the limits or get someone else's IP blocked.
>
> Trust only your proxy's addresses, and firewall the origin so it can't be reached around the proxy.

### Geolocation Provider
```php
    // Defaults to ipwho.is — free, HTTPS, no API key required.
    // Override to use your own provider; must return JSON compatible with ipwho.is response format.
    'geo_provider_url' => 'https://ipwho.is',
    'geo_timeout' => 2,                // seconds for the whole request
    'geo_connect_timeout' => 1,        // seconds to connect
    'geo_failure_cache_seconds' => 300, // remember a failed lookup per IP this long
    'geo_circuit_threshold' => 5,      // failures within a minute that pause lookups...
    'geo_circuit_cooldown' => 60,      // ...for this many seconds
```

Lookups happen synchronously during login, so they're kept short and fail fast:
- Private and reserved IPs are never sent to the provider; they're reported as `Local`.
- A failed lookup is remembered for that IP, so it isn't retried on every request.
- If the provider keeps failing (down, slow or rate limited), lookups pause for `geo_circuit_cooldown` seconds and a warning is logged.

Whenever a location can't be determined, the country is `Unknown`.

> **Privacy:** each new public IP that signs in, or fails to, is sent to the provider (ipwho.is by default) and cached for an hour. Mention this in your privacy policy, point `geo_provider_url` at a provider you trust, or set `SENTINEL_LOG_GEO_PROVIDER_URL=` (empty) to turn lookups off. With lookups off every location is `Unknown`: new-location checks don't run, and geo-fencing with `block_unknown` on would refuse everyone, so turn geo-fencing off too.

> For high-traffic apps, consider a provider with a paid quota, or a self-hosted one. The free ipwho.is tier has usage limits, and an attacker sending failed logins from many IPs consumes lookups.

### Geo-Fencing
```php
    'geo_fencing' => [
        'enabled'           => false,
        'allowed_countries' => ['United States', 'Canada'],
        'block_unknown'     => true, // block logins whose country could not be determined
    ],
```

`block_unknown` decides what happens when the location lookup fails:
- `true` (the default) fails closed. That's safer, but a provider outage, or an attacker exhausting its quota, blocks every login.
- `false` fails open during outages.

Every request from a blocked country is refused, but `geo_fence_blocked` is logged only once per visitor and account within `brute_force.window`. Failed logins from blocked countries count toward the brute-force limits like any others.

Private-network and localhost IPs (`Local`) are blocked unless you add `Local` to `allowed_countries`.

### SSO
```php
    'sso' => ['enabled' => false, 'client_id' => 'default_client', 'token_ttl_minutes' => 5],
```

### New Location Verification
```php
    'location_verification' => [
        'enabled' => true,
        'channels' => ['mail'],
        'token_ttl' => 1440, // Minutes until verify/deny links expire (24 hours)
        'redirect_after_verify' => '/',
        'redirect_after_deny' => '/',
    ],
```

### Environment Variables
Add these to `.env`:
```env
    SENTINEL_LOG_ENABLED=true
    SENTINEL_LOG_2FA_ENABLED=true
    SENTINEL_LOG_2FA_REQUIRED=false
    SENTINEL_LOG_2FA_SETUP_ROUTE=two-factor.setup
    SENTINEL_LOG_2FA_TRUSTED_DEVICES_ENABLED=true
    SENTINEL_LOG_2FA_TRUSTED_DEVICES_DAYS=30
    SENTINEL_LOG_GEO_PROVIDER_URL=https://ipwho.is
    SENTINEL_LOG_GEO_FENCING_ENABLED=true
    SENTINEL_LOG_GEO_FENCING_ALLOWED_COUNTRIES="United States,Canada"
    SENTINEL_LOG_LOCATION_VERIFICATION_ENABLED=true
    SENTINEL_LOG_BRUTE_FORCE_BLOCK_MINUTES=15
    SENTINEL_LOG_BRUTE_FORCE_ACCOUNT_THRESHOLD=20
    SENTINEL_LOG_MAX_SESSIONS=
    SENTINEL_LOG_END_SESSIONS_ON_PASSWORD_CHANGE=true
    SENTINEL_LOG_NOTIFY_PASSWORD_CHANGED=true
    SENTINEL_LOG_SLACK_WEBHOOK_URL=
    SENTINEL_LOG_DISCORD_WEBHOOK_URL=
    SENTINEL_LOG_TEAMS_WEBHOOK_URL=
    SENTINEL_LOG_TELEGRAM_BOT_TOKEN=
    SENTINEL_LOG_TELEGRAM_CHAT_ID=
    SENTINEL_LOG_WEBHOOK_URL=
```

## Usage Examples
 
### 2FA Setup
Generate a 2FA secret and QR code:
```php
    use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;
    
    // 1. Create a secret and show it as a QR code. 2FA isn't on yet.
    $service = app(TwoFactorAuthenticationService::class);
    $user->forceFill(['two_factor_secret' => $service->generateSecret()])->save();
    $qrCodeUrl = $service->getQrCodeUrl($user->two_factor_secret, $user->email);
    // An otpauth:// link named after your app (config('app.name')). Render it
    // as a QR code, e.g. with bacon/bacon-qr-code, for the user to scan.

    // 2. Turn it on only once the user has typed a code from their app, so a
    //    bad scan can't lock them out of their account.
    if ($service->verifyCode($user->two_factor_secret, (string) request('code'))) {
        $user->forceFill(['two_factor_enabled_at' => now()])->save();
    }
```

Protect routes with 2FA middleware:
```php
    Route::middleware('sentinel-log.2fa')->group(function () {
        Route::get('/dashboard', fn() => 'Protected!');
    });
```

Verify 2FA code:
```php
    Route::post('/2fa/verify', function (TwoFactorAuthenticationService $service) {
        $user = auth()->user();

        if ($service->isLockedOut($user)) {
            return back()->withErrors(['code' => 'Too many attempts. Try again in ' . $service->secondsUntilUnlocked($user) . ' seconds.']);
        }

        if ($service->attempt($user, (string) request('code'))) {
            return redirect()->intended('/dashboard');
        }

        return back()->withErrors(['code' => 'Invalid 2FA code']);
    })->name('two-factor.verify')->middleware('auth');
```

`attempt()` checks the code, limits wrong guesses per user and blocks replayed codes. On success it marks the session as verified **for that user** and regenerates the session ID. 2FA attempts are also written to the audit log as `2fa_verified` or `2fa_failed`, and a lockout as one `2fa_locked` entry.

> **Upgrading from an earlier version?** Replace `verifyCode()` + `session(['2fa_verified' => true])` with `attempt()`. The old flag still works, but it is now cleared on every login and logout and bound to the user the first time the middleware sees it. That closes a bypass where a 2FA pass on one account carried over to another account logged in later in the same session. Calling `verifyCode()` directly is not rate limited, so switch to `attempt()` to get brute-force protection.
>
> If your flow checks the 2FA code **before** calling `Auth::login()` (as Fortify does), call `attempt()` or `markVerified($user)` before logging the user in. A verification bound to the user who then logs in is kept. The old `2fa_verified` flag set before login is not kept, because it can't be told apart from one left over by another account.

### 2FA Recovery Codes
Recovery codes let users sign in when they lose their phone. Create them when a user turns on 2FA, and show them once:
```php
    $codes = $service->generateRecoveryCodes($user); // 8 codes like "K7QD-2MXA-P4RT-ZB6N"
```

Only hashes are stored, so the codes can't be shown again. Calling this again replaces the old codes.

Accept a recovery code on the 2FA page:
```php
    Route::post('/2fa/recovery', function (TwoFactorAuthenticationService $service) {
        if ($service->attemptRecoveryCode(auth()->user(), (string) request('code'))) {
            return redirect()->intended('/dashboard');
        }

        return back()->withErrors(['code' => 'Invalid recovery code']);
    })->name('two-factor.verify.recovery')->middleware('auth');
```

- Each code works once. Case, spaces and dashes don't matter.
- Wrong recovery codes and wrong authenticator codes share one limit (`max_attempts`).
- Use is written to the audit log as `2fa_recovery_code_used`.
- `remainingRecoveryCodes($user)` returns how many are left, so you can remind users to create new ones.
- Call `deleteRecoveryCodes($user)` when a user turns off 2FA or deletes their account.
- Put Laravel's `password.confirm` middleware on the routes that turn 2FA off and that create new recovery codes. New codes are a way past 2FA, so someone at an unlocked, signed-in computer must not be able to get them, or to switch 2FA off.

> Keep the route name starting with your `verify_route` name (`two-factor.verify` here). The 2FA middleware then lets the request through if it covers this route.

### Trusted devices (remember this device)
Let users skip the 2FA challenge on a browser they trust. After they pass the challenge, call `trust()` if they ticked "Don't ask again on this device":
```php
    use Harryes\SentinelLog\Services\TrustedDeviceService;

    Route::post('/2fa/verify', function (TwoFactorAuthenticationService $service, TrustedDeviceService $devices) {
        $user = auth()->user();

        if (! $service->attempt($user, (string) request('code'))) {
            return back()->withErrors(['code' => 'Invalid code']);
        }

        if (request()->boolean('remember_device')) {
            $devices->trust($user); // skips the challenge on this browser for 30 days
        }

        return redirect()->intended('/dashboard');
    })->name('two-factor.verify.store')->middleware('auth');
```

On the next login from that browser, the `sentinel-log.2fa` middleware lets the user straight through and logs `2fa_trusted_device`. Nothing else changes in your app.

- `trust()` gives the browser a new HttpOnly trust cookie of its own, for that user only. Another browser, or another account on the same browser, still gets the challenge.
- `trust()` only works in a session that has just passed 2FA for that user. Otherwise it returns `null`.
- A cookie the browser already had is never reused, so a cookie planted by someone else can't become trusted.
- Trust ends after `days` (30 by default), and the cookie expires with it. It also ends early when:
  - the user's password changes or is reset, even if your app does nothing else,
  - the user's 2FA secret changes (2FA turned off and on again),
  - the user clicks "deny this login" in a new-location email (this removes all of their trusted devices, because someone else has their password),
  - you revoke it.
- Only a hash of the trust cookie is stored.

Show and manage trusted devices on an account page:
```php
    $devices->devices($user);        // the current browser first; each has name, ip_address, last_used_at, expires_at, is_current
    $devices->revoke($user, $id);    // stop trusting one (false if it isn't this user's)
    $devices->revokeAll($user);      // stop trusting all of them
```

> Like any "remember this device" feature, someone with both the password and the browser's trust cookie can sign in without a code until the trust ends. A password change ends it automatically. Changing the app key ends all trust, and so does Laravel rehashing a password at login after you change the hashing cost.

### Failed Login Attempt Notifications

To receive notifications when a user's account hits the failed attempt threshold, implement the `NotifiableWithFailedAttempt` contract on your User model alongside the `NotifiesAuthenticationEvents` trait:

```php
use Harryes\SentinelLog\Contracts\NotifiableWithFailedAttempt;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Traits\NotifiesAuthenticationEvents;

class User extends Authenticatable implements NotifiableWithFailedAttempt
{
    use NotifiesAuthenticationEvents;

    public function notifyFailedAttempt(AuthenticationLog $log): void
    {
        $this->notify(new YourFailedAttemptNotification($log));
    }
}
```

The method is called automatically by the `LogFailedLogin` listener once the threshold defined in `notifications.failed_attempt.threshold` is reached within the configured time window.

### SSO Integration
Generate an SSO token:
```php
    use Harryes\SentinelLog\Services\SsoAuthenticationService;
    
    $ssoService = new SsoAuthenticationService();
    $token = $ssoService->generateToken(auth()->user(), 'client_app_1');
```

Log the user in on the receiving app. Send the token in the POST body, never the query string, so it doesn't end up in server logs, browser history or `Referer` headers:
```php
    use Harryes\SentinelLog\Services\SsoAuthenticationService;

    Route::post('/sso/callback', function (SsoAuthenticationService $sso) {
        $user = $sso->login((string) request()->input('sso_token'), 'client_app_1');

        abort_if($user === null, 403, 'Invalid or expired sign-in link.');

        request()->session()->regenerate();

        return redirect()->intended('/dashboard');
    });
```

`login()` validates and consumes the token, then logs its user in. With `sso.enabled` on, the login is recorded as an `sso_login` event. If you only need the user, without logging them in, use `validateToken()`.

SSO tokens are:
- **single-use**, enforced by the database, so two concurrent requests can't both use the same token;
- **short-lived**: `token_ttl_minutes`, default 5;
- **stored only as a SHA-256 hash**, so a database leak doesn't expose working tokens.

> **Upgrading:** tokens issued before this version were stored in plaintext and are no longer accepted, so issue a new one. A published config that still sets `token_lifetime` (hours) keeps working, but switch to `token_ttl_minutes`. The `LogSsoLogin` listener no longer reads `sso_token` from the request; call `login()` or `validateToken()` instead.

### Device Recognition

SentinelLog uses a **persistent cookie token** as the primary device identity signal — the same approach used by GitHub, Google, and Stripe.

**How it works:**
- On first login from a browser, a cryptographically random 64-character token is generated and stored in a long-lived `sentinel_device_token` cookie (2 years, HttpOnly, SameSite=Lax). With non-default `session.domain`, `session.path` or `session.same_site` settings it follows them, and its name gets a short suffix
- On every subsequent login, the cookie is read and looked up in the login history
- If the token is not found → new device → `NewDeviceLogin` notification sent
- If the token is found → recognised device → no notification

**Why a cookie and not a header hash?**  
Header-based hashes that include the IP address break for mobile users (WiFi ↔ cellular), dynamic IPs, and VPN users. The cookie token is stable across all of these. A secondary header hash (User-Agent + Accept-Language + Accept-Encoding) is still stored in `device_info` alongside the token for forensic reference.

**To enable new device notifications**, set in config:
```php
'notifications' => [
    'new_device' => ['enabled' => true, 'channels' => ['mail']],
],
```

> **Upgrading from a previous version?** Existing login records have no `token` field in `device_info`. Each user will receive a single "new device" email on their first login after the upgrade — after which the cookie is set and recognition is stable.

### Session Management
View active sessions:
```php
    $sessions = auth()->user()->authenticationLogs()->with('session')->get();
```

### Brute Force & Geo-Fencing
Attempts are automatically rate-limited per account and IP, per IP and per account across IPs (see [Brute Force Protection](#brute-force-protection)). Geo-fencing blocks logins from unallowed countries based on `config/sentinel-log.php`.

### New Location Verification
When a user logs in from a city/country they have never used before, SentinelLog automatically sends them a `NewLocationLogin` notification with two action links:

- **Yes, this was me** — opens a confirmation page. The user clicks confirm which submits a `POST` request, marking the location as trusted and logging a `location_verified` event.
- **No, deny this login** — opens a confirmation page showing the location and IP details. The user clicks confirm which submits a `POST` request to revoke the session, logging a `location_denied` event. The revoked session is logged out on its next request by the `TrackSessionActivity` middleware. Because someone else has the password, the user's "remember me" logins and trusted devices are ended too. This works with every session driver, including `file` and `cookie`, and requires `sessions.enabled`.

> **Why confirmation pages for both links?** Email security scanners (Outlook Safe Links, Apple Mail, Gmail) automatically follow every link in an email on delivery. Without a confirmation step, scanners would silently trust or revoke the session before the user even reads the email.

Both confirmation pages are Blade templates you can customise — see the installation steps above.

The links expire after `token_ttl` minutes (default 1440, 24 hours), so a user who reads the email the next morning can still deny the login. Each link works once. Only a SHA-256 hash of each link token is stored, so a leaked table or backup cannot be used to trust or deny anyone's login. No application code changes are required — the check runs inside the `LogSuccessfulLogin` listener on every login.

To disable the feature:
```env
SENTINEL_LOG_LOCATION_VERIFICATION_ENABLED=false
```

To prune expired, unactioned verification records:
```php
    use Harryes\SentinelLog\Services\LocationVerificationService;

    app(LocationVerificationService::class)->pruneExpired();
```

## Events

SentinelLog dispatches Laravel events, so your app can react in its own way: post to an incident channel, lock an account, or ask a user to change their password.

| Event | When | Properties |
|---|---|---|
| `AccountThrottled` | An account reaches the failed-login limit from one IP (once per window), or across all IPs (`acrossIps` true, once per series of locks) | `user` (null for unknown accounts), `ip`, `attempts`, `acrossIps` |
| `IpBlocked` | An IP is blocked for password spraying | `ip`, `block` |
| `GeoFenceBlocked` | A request from a blocked country is refused (once per visitor and window) | `user`, `ip`, `location` |
| `TwoFactorLockedOut` | Too many wrong 2FA codes (once per lockout) | `user`, `secondsUntilUnlocked` |
| `RecoveryCodeUsed` | A user passes 2FA with a recovery code | `user`, `remaining` |
| `NewDeviceDetected` | A user logs in from a new browser | `user`, `log` |
| `SessionHijacked` | A session seems to be used from another browser | `user`, `log`, `reason` |
| `LocationLoginDenied` | A user clicks "deny this login" in a new-location email | `verification` |
| `DeviceTrusted` | A user trusts a browser to skip the 2FA challenge | `user`, `device` |
| `PasswordChanged` | A user's password changes or is reset (once per change) | `user` |

All of them are in the `Harryes\SentinelLog\Events` namespace and implement the `SecurityEvent` interface, so you can listen for that to get every one:

```php
use Harryes\SentinelLog\Events\RecoveryCodeUsed;
use Illuminate\Support\Facades\Event;

Event::listen(RecoveryCodeUsed::class, function (RecoveryCodeUsed $event) {
    if ($event->remaining < 3) {
        $event->user->notify(new LowOnRecoveryCodes($event->remaining));
    }
});
```

- Events fire whether or not the matching built-in alert is turned on.
- If a listener throws, the error is reported and the package carries on. A broken listener can't let a refused login through or break a login.
- Heavy work, like calling another service, belongs in a [queued listener](https://laravel.com/docs/events#queued-event-listeners), because these events fire during the request. The events use `SerializesModels`, so the queue stores only model references and the listener gets fresh models. Session IDs and password hashes never end up in the jobs table or Redis.

## Scheduled Maintenance

SentinelLog accumulates records over time, and authentication logs hold personal data (IP addresses, locations, User-Agents). Schedule the prune command once:

```php
// routes/console.php (Laravel 11+) or App\Console\Kernel::schedule() (Laravel 10)
Schedule::command('sentinel-log:prune')->daily();
```

It runs every cleanup below and prints what it deleted:

| What it deletes | Controlled by |
|---|---|
| Authentication log entries older than `prune.days` | `AuthenticationLog::pruneOlderThan()` |
| Answered (trusted/denied) location checks older than `prune.days` | `LocationVerificationService::pruneActionedOlderThan()` |
| Expired, unanswered location checks | `LocationVerificationService::pruneExpired()` |
| Expired IP blocks | `BruteForceProtectionService::pruneExpired()` |
| Tracked sessions idle longer than `session.lifetime` | `SessionTrackingService::pruneStale()` |
| Expired SSO tokens | `SsoAuthenticationService::pruneExpired()` |
| Expired trusted devices | `TrustedDeviceService::pruneExpired()` |

```php
'prune' => [
    'enabled' => env('SENTINEL_LOG_PRUNE_ENABLED', true), // false: the command deletes nothing
    'days'    => env('SENTINEL_LOG_PRUNE_DAYS', 30),
],
```

Run `php artisan sentinel-log:prune --days=90` to use a different retention period once. The individual methods can still be scheduled on their own if you prefer; they do not check `prune.enabled`, because calling one is already an explicit request.

> **Upgrading:** the five separate `Schedule::call(...)` entries from earlier versions of this README still work. You can replace them with the single command.

> **What is stored, and how much:** the device cookie value is stored only as a SHA-256 hash; rows written by earlier versions keep the raw value until they are pruned. User-Agent and other header values are capped at 512 characters. Once an account is throttled or an IP is blocked, further failed attempts are refused without writing a row, so a flood of requests cannot grow the table without bound.

> **Note on IP blocks:** A blocked IP is considered inactive once its `expires_at` timestamp passes — no record deletion is needed for the block to stop working. `pruneExpired()` is purely a housekeeping concern.

## Keeping the Log Trustworthy

The authentication log lives in your app's database, so anyone who can write to that database can also change or delete log entries, including an attacker who got in and wants to hide it. For a log you can rely on during an incident:

- **Send a copy somewhere the app can't change.** Forward each entry to a log channel that ships to an append-only store (a SIEM, CloudWatch, Papertrail, syslog on another host). Entries already written there can't be edited from the app:

  ```php
  use Harryes\SentinelLog\Models\AuthenticationLog;
  use Illuminate\Support\Facades\Log;

  // In a service provider's boot() method.
  AuthenticationLog::created(function (AuthenticationLog $log) {
      Log::channel('security')->info('auth.' . $log->event_name, $log->only([
          'authenticatable_type', 'authenticatable_id', 'ip_address', 'is_successful', 'event_at',
      ]));
  });
  ```

  Security incidents are also [events](#events): listen for `SecurityEvent` to send them to the same place.
- **Limit what the web app's database user can do.** The app only needs to insert and read log rows. Give it `INSERT` and `SELECT` on the log table, and run `sentinel-log:prune` with a separate user that may delete.
- **Keep backups** of the log table outside the app's reach, for as long as your retention policy needs.
- **Keep logging on.** With `enabled` or `events.*` off, nothing is written for those events (the protections keep working).

The log holds personal data (IP addresses, locations, browsers), so keep only what you need; see `prune.days` above.

## Contributing
Submit issues or pull requests on GitHub. Feedback is welcome!

## License
This package is open-sourced under the MIT License.
