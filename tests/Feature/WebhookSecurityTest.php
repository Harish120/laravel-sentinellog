<?php

declare(strict_types=1);

use Harryes\SentinelLog\Channels\CustomWebhookChannel;
use Harryes\SentinelLog\Channels\DiscordWebhookChannel;
use Harryes\SentinelLog\Channels\SlackWebhookChannel;
use Harryes\SentinelLog\Channels\TelegramWebhookChannel;
use Harryes\SentinelLog\Channels\WebhookChannel;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Notifications\NewDeviceLogin;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Log\Events\MessageLogged;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;

/**
 * A notifiable whose per-user destination is whatever we choose, as if a user
 * had saved it in their profile.
 */
function notifiableRoutedTo(?string $url): object
{
    return new class($url) {
        public function __construct(private ?string $url) {}

        public function routeNotificationFor(string $driver): ?string
        {
            return $this->url;
        }
    };
}

function deviceAlert(): NewDeviceLogin
{
    $user = makeUser();

    return new NewDeviceLogin(AuthenticationLog::create([
        'authenticatable_id'   => $user->id,
        'authenticatable_type' => get_class($user),
        'event_name'           => 'login',
        'ip_address'           => '1.2.3.4',
        'is_successful'        => true,
        'event_at'             => now(),
    ]));
}

/**
 * Collect every log message (with its context) written from now on.
 * Returns a live object: a plain array would be copied empty on return.
 *
 * @return ArrayObject<int, string>
 */
function captureLogs(): ArrayObject
{
    /** @var ArrayObject<int, string> $messages */
    $messages = new ArrayObject;
    Event::listen(MessageLogged::class, function (MessageLogged $event) use ($messages) {
        $messages[] = $event->message . ' ' . json_encode($event->context);
    });

    return $messages;
}

/**
 * @param ArrayObject<int, string> $logs
 */
function loggedText(ArrayObject $logs): string
{
    expect(count($logs))->toBeGreaterThan(0, 'expected a warning to be logged');

    return implode("\n", $logs->getArrayCopy());
}

beforeEach(function () {
    Http::fake();
    config([
        'sentinel-log.channels.webhook.webhook_url'   => null,
        'sentinel-log.channels.webhook.allowed_hosts' => [],
        'sentinel-log.channels.slack.allowed_hosts'   => ['hooks.slack.com'],
        'sentinel-log.channels.discord.allowed_hosts' => ['discord.com', 'discordapp.com', '*.discord.com'],
    ]);
});

it('refuses per-user URLs that would reach internal or reserved addresses', function (string $url, array $dns) {
    fakeDns($dns);

    (new CustomWebhookChannel)->send(notifiableRoutedTo($url), deviceAlert());

    Http::assertNothingSent();
})->with([
    'cloud metadata IP'         => ['https://169.254.169.254/latest/meta-data/', []],
    'plain http'                => ['http://hooks.example.com/x', ['hooks.example.com' => ['203.0.113.10']]],
    'localhost'                 => ['https://localhost/admin', ['localhost' => ['127.0.0.1']]],
    'resolves to private IP'    => ['https://internal.example.com/x', ['internal.example.com' => ['10.0.0.5']]],
    'one private answer of two' => ['https://mixed.example.com/x', ['mixed.example.com' => ['203.0.113.10', '192.168.1.1']]],
    'IPv4-mapped IPv6 loopback' => ['https://[::ffff:127.0.0.1]/x', []],
    'IPv6 loopback'             => ['https://[::1]/x', []],
    'carrier-grade NAT'         => ['https://cgnat.example.com/x', ['cgnat.example.com' => ['100.64.1.1']]],
    'embedded credentials'      => ['https://user:pass@hooks.example.com/x', ['hooks.example.com' => ['203.0.113.10']]],
    'host does not resolve'     => ['https://nowhere.example.com/x', []],
]);

it('allows a per-user URL on a public host', function () {
    fakeDns(['hooks.example.com' => ['203.0.113.10']]);

    (new CustomWebhookChannel)->send(notifiableRoutedTo('https://hooks.example.com/sentinel'), deviceAlert());

    Http::assertSent(fn ($request) => $request->url() === 'https://hooks.example.com/sentinel');
});

it('enforces the channel host allowlist for per-user URLs', function (string $url, bool $allowed) {
    fakeDns([parse_url($url, PHP_URL_HOST) => ['203.0.113.10']]);

    (new DiscordWebhookChannel)->send(notifiableRoutedTo($url), deviceAlert());

    $allowed ? Http::assertSentCount(1) : Http::assertNothingSent();
})->with([
    'exact host'           => ['https://discord.com/api/webhooks/1/x', true],
    'allowed subdomain'    => ['https://ptb.discord.com/api/webhooks/1/x', true],
    'look-alike suffix'    => ['https://evil-discord.com/api/webhooks/1/x', false],
    'allowed host as label' => ['https://discord.com.evil.example/api/webhooks/1/x', false],
]);

it('still trusts operator-configured URLs, even on private networks', function () {
    config(['sentinel-log.channels.webhook.webhook_url' => 'http://n8n.internal:5678/webhook/sentinel']);

    (new CustomWebhookChannel)->send(notifiableRoutedTo(null), deviceAlert());

    Http::assertSent(fn ($request) => $request->url() === 'http://n8n.internal:5678/webhook/sentinel');
});

it('never follows redirects and pins per-user requests to the validated IP', function () {
    fakeDns(['hooks.slack.com' => ['203.0.113.10']]);
    $options = [];
    Http::fake(function ($request, array $requestOptions) use (&$options) {
        $options = $requestOptions;

        return Http::response('ok');
    });

    (new SlackWebhookChannel)->send(notifiableRoutedTo('https://hooks.slack.com/services/T/B/x'), deviceAlert());

    expect($options['allow_redirects'] ?? null)->toBeFalse()
        ->and($options['curl'][CURLOPT_RESOLVE] ?? null)->toBe(['hooks.slack.com:443:203.0.113.10']);
});

it('does not follow redirects for configured URLs either', function () {
    config(['sentinel-log.channels.webhook.webhook_url' => 'https://hooks.example.com/x']);
    $options = [];
    Http::fake(function ($request, array $requestOptions) use (&$options) {
        $options = $requestOptions;

        return Http::response('', 302, ['Location' => 'http://169.254.169.254/']);
    });

    (new CustomWebhookChannel)->send(notifiableRoutedTo(null), deviceAlert());

    expect($options['allow_redirects'] ?? null)->toBeFalse();
});

it('keeps the Telegram bot token out of logs when delivery fails', function () {
    config([
        'sentinel-log.channels.telegram.bot_token' => '123456:SECRET-bot-token',
        'sentinel-log.channels.telegram.chat_id'   => '42',
    ]);
    Http::fake(fn () => throw new ConnectionException('cURL error 28: Operation timed out for https://api.telegram.org/bot123456:SECRET-bot-token/sendMessage'));
    $logs = captureLogs();

    (new TelegramWebhookChannel)->send(notifiableRoutedTo(null), deviceAlert());

    $text = loggedText($logs);

    expect($text)->not->toContain('SECRET-bot-token')
        ->and($text)->toContain('api.telegram.org');
});

it('keeps secret webhook paths out of logs when delivery fails', function () {
    config(['sentinel-log.channels.slack.webhook_url' => 'https://hooks.slack.com/services/T000/B000/SECRETPATH']);
    Http::fake(fn () => throw new ConnectionException('Could not resolve host for https://hooks.slack.com/services/T000/B000/SECRETPATH'));
    $logs = captureLogs();

    (new SlackWebhookChannel)->send(notifiableRoutedTo(null), deviceAlert());

    $text = loggedText($logs);

    expect($text)->not->toContain('SECRETPATH')
        ->and($text)->toContain('hooks.slack.com');
});

it('names only the host when refusing an unsafe per-user URL', function () {
    fakeDns(['internal.example.com' => ['10.0.0.5']]);
    $logs = captureLogs();

    (new CustomWebhookChannel)->send(notifiableRoutedTo('https://internal.example.com/secret-path?token=abc'), deviceAlert());

    $text = loggedText($logs);

    expect($text)->toContain('internal.example.com')
        ->and($text)->not->toContain('secret-path')
        ->and($text)->not->toContain('token=abc');
});

it('redacts URLs and bot tokens from arbitrary error messages', function () {
    expect(WebhookChannel::redact('failed for https://discord.com/api/webhooks/1/TOKEN?x=1 and bot987:abc_DEF-1'))
        ->toBe('failed for https://discord.com/[redacted] and bot[redacted]');
});
