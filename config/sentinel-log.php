<?php

declare(strict_types=1);

return [
    // Writing the authentication log: `enabled` for all of it, `events` for
    // login, logout and failed-login entries. These only decide what is
    // written. Brute force protection, the geo-fence, session tracking and
    // the other protections have their own switches below and keep working
    // with logging off.
    'enabled' => env('SENTINEL_LOG_ENABLED', true),
    'events' => [
        'login' => true,
        'logout' => true,
        'failed' => true,
    ],
    'table_name' => 'authentication_logs',
    // Used by the `sentinel-log:prune` command; schedule it daily. Logs hold
    // IP addresses, locations and attacker-supplied headers, so keep them
    // only as long as you need them. With `enabled` false the command
    // deletes nothing.
    'prune' => [
        'enabled' => env('SENTINEL_LOG_PRUNE_ENABLED', true),
        'days' => env('SENTINEL_LOG_PRUNE_DAYS', 30),
    ],
    'notifications' => [
        'new_device' => [
            'enabled' => env('SENTINEL_LOG_NOTIFY_NEW_DEVICE', true),
            'channels' => ['mail'],
            'threshold' => 1,
        ],
        'failed_attempt' => [
            'enabled' => env('SENTINEL_LOG_NOTIFY_FAILED_ATTEMPT', true),
            'channels' => ['mail'],
            'threshold' => 3,
            'window' => 60,
        ],
        'session_hijacking' => [
            'enabled' => env('SENTINEL_LOG_NOTIFY_HIJACKING', true),
            'channels' => ['mail'],
        ],
        // "Your password was changed": sent when a signed-in user changes
        // their password, and after a password reset.
        'password_changed' => [
            'enabled' => env('SENTINEL_LOG_NOTIFY_PASSWORD_CHANGED', true),
            'channels' => ['mail'],
        ],
    ],
    'two_factor' => [
        'enabled'      => env('SENTINEL_LOG_2FA_ENABLED', false),
        'required'     => env('SENTINEL_LOG_2FA_REQUIRED', false), // force all TwoFactorAuthenticatable users to set up 2FA
        'middleware'   => 'sentinel-log.2fa',
        'setup_route'  => env('SENTINEL_LOG_2FA_SETUP_ROUTE', 'two-factor.setup'),
        'verify_route' => env('SENTINEL_LOG_2FA_VERIFY_ROUTE', 'two-factor.verify'), // route for TOTP code challenge
        // Wrong codes allowed per user within `decay_minutes` before
        // TwoFactorAuthenticationService::attempt() refuses all codes until the
        // window passes. Stops brute-forcing the 1,000,000 possible codes.
        'max_attempts'  => env('SENTINEL_LOG_2FA_MAX_ATTEMPTS', 5),
        'decay_minutes' => env('SENTINEL_LOG_2FA_DECAY_MINUTES', 15),
        // "Remember this device": after passing 2FA, a user can trust their
        // browser (TrustedDeviceService::trust()) so it skips the challenge
        // for `days`. Nothing is trusted unless your app calls trust().
        'trusted_devices' => [
            'enabled' => env('SENTINEL_LOG_2FA_TRUSTED_DEVICES_ENABLED', true),
            'days'    => env('SENTINEL_LOG_2FA_TRUSTED_DEVICES_DAYS', 30),
        ],
    ],
    'sessions' => [
        'enabled' => env('SENTINEL_LOG_SESSIONS_ENABLED', true),
        // The most devices a user can be signed in on at once; null for no
        // limit. A sign-in over the limit is refused (HTTP 403) until a
        // session ends or the user signs out elsewhere. Only sessions active
        // within your session.lifetime count, so expired ones never hold a slot.
        'max_active' => env('SENTINEL_LOG_MAX_SESSIONS'),
        // Adds the TrackSessionActivity middleware to the `web` group. It
        // refreshes last_activity and enforces revocation ("deny this login").
        // If you disable this, apply the 'sentinel-log.sessions' middleware alias
        // to your authenticated routes yourself.
        'track_activity' => env('SENTINEL_LOG_SESSIONS_TRACK_ACTIVITY', true),
        // Minimum seconds between last_activity writes for one session.
        'touch_interval' => 60,
        // Hijacking detection on every request (needs track_activity). Each
        // session is bound to the device cookie it logged in with; a stolen
        // session cookie used from another browser does not carry it.
        'device_binding' => env('SENTINEL_LOG_SESSIONS_DEVICE_BINDING', true),
        // What to do on a mismatch: 'logout' revokes the session everywhere and
        // alerts the user; 'notify' only alerts. Either way it is logged as
        // `hijacking_detected`, once per session.
        'binding_action' => env('SENTINEL_LOG_SESSIONS_BINDING_ACTION', 'logout'),
        // When a user's password changes, sign out their other sessions and
        // "remember me" devices. The session that changed it stays signed in.
        // A password reset ("forgot password") signs out every session.
        // Sessions are checked by the TrackSessionActivity middleware.
        'end_on_password_change' => env('SENTINEL_LOG_END_SESSIONS_ON_PASSWORD_CHANGE', true),
    ],
    'brute_force' => [
        'enabled' => env('SENTINEL_LOG_BRUTE_FORCE_ENABLED', true),
        // Failed attempts against ONE account from ONE IP (or IPv6 network)
        // within `window` minutes before that account is throttled (HTTP 429)
        // for that IP. Other users on the same IP are not affected.
        'threshold' => 5,
        'window' => 15,
        // Failed attempts from one IP across ANY accounts within `window`
        // minutes before the whole IP is blocked. Catches password spraying.
        // Kept well above `threshold` so a shared office or carrier IP is not
        // locked out by a few typos.
        'ip_threshold' => env('SENTINEL_LOG_BRUTE_FORCE_IP_THRESHOLD', 50),
        // The first block lasts `block_minutes`. Each new block of the same IP
        // doubles it, up to `block_duration` hours. An IP that stays clean for
        // `block_duration` hours after a block starts again from the first step.
        'block_minutes' => env('SENTINEL_LOG_BRUTE_FORCE_BLOCK_MINUTES', 15),
        'block_duration' => 24,
        // Failed attempts against ONE account from ALL IPs within `window`
        // minutes. Catches guessing spread across many IPs. The account is
        // then refused for 1 minute, and each further failure refuses it for
        // twice as long, up to `account_lock_minutes`. Browsers that have
        // signed in to the account before can still sign in.
        'account_threshold' => env('SENTINEL_LOG_BRUTE_FORCE_ACCOUNT_THRESHOLD', 20),
        'account_lock_minutes' => 15,
        // IPv6 clients usually control a whole /64, so they are counted and
        // blocked per network rather than per address.
        'ipv6_prefix' => 64,
        // IPs or CIDR ranges that are never IP-blocked (e.g. your office or VPN
        // egress). The per-account throttle still applies to them.
        'allowlist' => array_values(array_filter(explode(',', (string) env('SENTINEL_LOG_BRUTE_FORCE_ALLOWLIST', '')))),
    ],
    'geo_test_ip' => env('SENTINEL_LOG_GEO_TEST_IP', null),

    // Base URL of the geolocation provider. The package appends /{ip} to this URL.
    // Default uses ipwho.is — free, HTTPS, no API key required.
    // Custom providers must return JSON with: success (bool), country, city, latitude, longitude, ip.
    'geo_provider_url' => env('SENTINEL_LOG_GEO_PROVIDER_URL', 'https://ipwho.is'),
    // Lookups run synchronously during login, so keep them short. A slow or
    // unreachable provider must never tie up your PHP workers.
    'geo_timeout' => env('SENTINEL_LOG_GEO_TIMEOUT', 2),                 // seconds, whole request
    'geo_connect_timeout' => env('SENTINEL_LOG_GEO_CONNECT_TIMEOUT', 1), // seconds, TCP/TLS connect
    // How long a failed lookup is remembered for an IP before it is retried.
    'geo_failure_cache_seconds' => 300,
    // After this many failed lookups within a minute, stop calling the provider
    // for `geo_circuit_cooldown` seconds. Locations are "Unknown" meanwhile.
    'geo_circuit_threshold' => 5,
    'geo_circuit_cooldown' => 60,
    'geo_fencing' => [
        'enabled' => env('SENTINEL_LOG_GEO_FENCING_ENABLED', false),
        'allowed_countries' => array_values(array_filter(explode(',', env('SENTINEL_LOG_GEO_FENCING_ALLOWED_COUNTRIES', 'United States,Canada')))),
        // Whether to block logins whose country could not be determined (provider
        // down, rate limited, or circuit breaker open). true = fail closed (safer,
        // but an outage blocks everyone); false = fail open.
        'block_unknown' => env('SENTINEL_LOG_GEO_FENCING_BLOCK_UNKNOWN', true),
    ],
    'sso' => [
        'enabled' => env('SENTINEL_LOG_SSO_ENABLED', false),
        'client_id' => env('SENTINEL_LOG_SSO_CLIENT_ID', 'default_client'),
        // Minutes an SSO token stays valid. Tokens are single-use and only
        // need to survive one redirect, so keep this short.
        'token_ttl_minutes' => env('SENTINEL_LOG_SSO_TOKEN_TTL_MINUTES', 5),
    ],

    'location_verification' => [
        'enabled' => env('SENTINEL_LOG_LOCATION_VERIFICATION_ENABLED', true),
        'channels' => ['mail'],
        'token_ttl' => 1440, // Minutes until the verify/deny links expire (24 hours)
        'redirect_after_verify' => '/',
        'redirect_after_deny' => '/',
    ],

    // Optional chat channels. Mail keeps working with zero setup, these only turn
    // on when you add their name to a notification's channels array above and
    // fill in the settings below. No extra composer packages needed, all of them
    // just take a plain HTTP POST.
    //
    // Per-user destinations returned by routeNotificationForSlack() etc. may
    // come from user input, so they must use https, resolve only to public
    // IPs, and match `allowed_hosts` when it is set. That blocks SSRF to
    // internal services or cloud metadata. Empty `allowed_hosts` means any
    // public host. The `webhook_url` values below come from you and are trusted.
    'channels' => [
        'slack' => [
            'webhook_url' => env('SENTINEL_LOG_SLACK_WEBHOOK_URL'),
            'timeout' => env('SENTINEL_LOG_SLACK_TIMEOUT', 3),
            'allowed_hosts' => ['hooks.slack.com'],
        ],
        'discord' => [
            'webhook_url' => env('SENTINEL_LOG_DISCORD_WEBHOOK_URL'),
            'timeout' => env('SENTINEL_LOG_DISCORD_TIMEOUT', 3),
            'allowed_hosts' => ['discord.com', 'discordapp.com', '*.discord.com'],
        ],
        'teams' => [
            'webhook_url' => env('SENTINEL_LOG_TEAMS_WEBHOOK_URL'),
            'timeout' => env('SENTINEL_LOG_TEAMS_TIMEOUT', 3),
            // Teams URLs vary (*.webhook.office.com, Power Automate on
            // *.logic.azure.com, ...); restrict this if you know yours.
            'allowed_hosts' => [],
        ],
        // Telegram needs a bot token and the chat id to post into instead of a
        // single webhook URL. Message @BotFather to create a bot and get a token,
        // then message your bot once and check https://api.telegram.org/bot<token>/getUpdates
        // to find the chat id.
        'telegram' => [
            'bot_token' => env('SENTINEL_LOG_TELEGRAM_BOT_TOKEN'),
            'chat_id' => env('SENTINEL_LOG_TELEGRAM_CHAT_ID'),
            'timeout' => env('SENTINEL_LOG_TELEGRAM_TIMEOUT', 3),
        ],
        // A catch-all for anything else, PagerDuty, Zapier, n8n, or your own
        // endpoint. Add 'webhook' to a notification's channels array and it will
        // POST that notification's normal database payload (toArray()) here.
        'webhook' => [
            'webhook_url' => env('SENTINEL_LOG_WEBHOOK_URL'),
            'timeout' => env('SENTINEL_LOG_WEBHOOK_TIMEOUT', 3),
            'allowed_hosts' => [],
        ],
    ],
];
