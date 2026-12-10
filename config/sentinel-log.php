<?php

declare(strict_types=1);

return [
    'enabled' => env('SENTINEL_LOG_ENABLED', true),
    'events' => [
        'login' => true,
        'logout' => true,
        'failed' => true,
    ],
    'table_name' => 'authentication_logs',
    'prune' => [
        'enabled' => true,
        'days' => 30,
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
    ],
    'two_factor' => [
        'enabled'      => env('SENTINEL_LOG_2FA_ENABLED', false),
        'required'     => env('SENTINEL_LOG_2FA_REQUIRED', false), // force all TwoFactorAuthenticatable users to set up 2FA
        'middleware'   => 'sentinel-log.2fa',
        'setup_route'  => env('SENTINEL_LOG_2FA_SETUP_ROUTE', 'two-factor.setup'),
        'verify_route' => env('SENTINEL_LOG_2FA_VERIFY_ROUTE', 'two-factor.verify'), // route for TOTP code challenge
    ],
    'sessions' => [
        'enabled' => env('SENTINEL_LOG_SESSIONS_ENABLED', true),
        // Concurrent sessions per user. Only sessions active within your
        // session.lifetime count, so expired ones never hold a slot.
        'max_active' => 5,
        // Adds the TrackSessionActivity middleware to the `web` group. It
        // refreshes last_activity and enforces revocation ("deny this login").
        // If you disable this, apply the 'sentinel-log.sessions' middleware alias
        // to your authenticated routes yourself.
        'track_activity' => env('SENTINEL_LOG_SESSIONS_TRACK_ACTIVITY', true),
        // Minimum seconds between last_activity writes for one session.
        'touch_interval' => 60,
    ],
    'brute_force' => [
        'enabled' => env('SENTINEL_LOG_BRUTE_FORCE_ENABLED', true),
        'threshold' => 5,
        'window' => 15,
        'block_duration' => 24,
    ],
    'geo_test_ip' => env('SENTINEL_LOG_GEO_TEST_IP', null),

    // Base URL of the geolocation provider. The package appends /{ip} to this URL.
    // Default uses ipwho.is — free, HTTPS, no API key required.
    // Custom providers must return JSON with: success (bool), country, city, latitude, longitude, ip.
    'geo_provider_url' => env('SENTINEL_LOG_GEO_PROVIDER_URL', 'https://ipwho.is'),
    'geo_fencing' => [
        'enabled' => env('SENTINEL_LOG_GEO_FENCING_ENABLED', false),
        'allowed_countries' => array_values(array_filter(explode(',', env('SENTINEL_LOG_GEO_FENCING_ALLOWED_COUNTRIES', 'United States,Canada')))),
    ],
    'sso' => [
        'enabled' => env('SENTINEL_LOG_SSO_ENABLED', false),
        'client_id' => env('SENTINEL_LOG_SSO_CLIENT_ID', 'default_client'),
        'token_lifetime' => 24, // Hours
    ],

    'location_verification' => [
        'enabled' => env('SENTINEL_LOG_LOCATION_VERIFICATION_ENABLED', true),
        'channels' => ['mail'],
        'token_ttl' => 30, // Minutes until the verify/deny links expire
        'redirect_after_verify' => '/',
        'redirect_after_deny' => '/',
    ],

    // Optional chat channels. Mail keeps working with zero setup, these only turn
    // on when you add their name to a notification's channels array above and
    // fill in the settings below. No extra composer packages needed, all of them
    // just take a plain HTTP POST.
    'channels' => [
        'slack' => [
            'webhook_url' => env('SENTINEL_LOG_SLACK_WEBHOOK_URL'),
            'timeout' => env('SENTINEL_LOG_SLACK_TIMEOUT', 3),
        ],
        'discord' => [
            'webhook_url' => env('SENTINEL_LOG_DISCORD_WEBHOOK_URL'),
            'timeout' => env('SENTINEL_LOG_DISCORD_TIMEOUT', 3),
        ],
        'teams' => [
            'webhook_url' => env('SENTINEL_LOG_TEAMS_WEBHOOK_URL'),
            'timeout' => env('SENTINEL_LOG_TEAMS_TIMEOUT', 3),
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
        ],
    ],
];
