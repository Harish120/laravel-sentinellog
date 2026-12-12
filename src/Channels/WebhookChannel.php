<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Channels;

use Harryes\SentinelLog\Support\WebhookUrlGuard;
use Illuminate\Notifications\Notification;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use InvalidArgumentException;
use Throwable;

/**
 * Base class for optional chat webhook channels (Slack, Discord, Microsoft
 * Teams, Telegram, and a generic custom webhook). A new channel is usually
 * just a small subclass naming its config key, route key, and notification
 * method. Telegram needs a different request shape (bot token in the URL,
 * chat id in the payload), so it overrides buildRequest() instead.
 *
 * These channels are opt-in. If one is not configured, or the request fails,
 * we log a warning and move on instead of throwing. A broken Slack webhook
 * must never take down a user's login.
 *
 * Security:
 *  - Per-notifiable URLs (routeNotificationFor*) may come from user input, so
 *    they go through WebhookUrlGuard: HTTPS only, public IPs only, and the
 *    channel's `allowed_hosts`. The connection is pinned to the checked IP.
 *    URLs from config are set by the operator and are trusted.
 *  - Redirects are never followed, so a URL can't bounce the request elsewhere.
 *  - Webhook URLs are secrets (anyone holding one can post to the channel), and
 *    the Telegram URL contains the bot token. Logged errors therefore show only
 *    the host, never the URL.
 */
abstract class WebhookChannel
{
    /**
     * The key under config('sentinel-log.channels.*') for this channel.
     */
    abstract protected function configKey(): string;

    /**
     * The route key notifiable models can use via routeNotificationFor().
     */
    abstract protected function routeKey(): string;

    /**
     * The method Laravel will call on the notification (e.g. toSlack).
     */
    abstract protected function notificationMethod(): string;

    /**
     * A short, human readable name used in log messages.
     */
    abstract protected function displayName(): string;

    public function send(object $notifiable, Notification $notification): void
    {
        $method = $this->notificationMethod();

        if (! method_exists($notification, $method)) {
            return;
        }

        $message = $notification->{$method}($notifiable);
        $payload = is_array($message) ? $message : $message->toArray();

        $request = $this->buildRequest($notifiable, $payload);

        if ($request === null) {
            Log::warning("SentinelLog: {$this->displayName()} channel is not configured, skipping notification.", [
                'notification' => get_class($notification),
            ]);

            return;
        }

        $pending = Http::timeout($this->timeout())->withoutRedirecting();

        if ($request['routed'] ?? false) {
            try {
                $target = WebhookUrlGuard::check($request['url'], $this->allowedHosts());
            } catch (InvalidArgumentException $e) {
                Log::warning("SentinelLog: refused to send {$this->displayName()} notification to an unsafe per-user URL: {$e->getMessage()}.", [
                    'notification' => get_class($notification),
                ]);

                return;
            }

            $pending = $pending->withOptions($this->pinTo($target));
        }

        try {
            $response = $pending->post($request['url'], $request['payload']);

            if ($response->failed()) {
                Log::warning("SentinelLog: {$this->displayName()} webhook returned an error response.", [
                    'notification' => get_class($notification),
                    'status'       => $response->status(),
                    'host'         => parse_url($request['url'], PHP_URL_HOST),
                ]);
            }
        } catch (Throwable $e) {
            Log::warning("SentinelLog: {$this->displayName()} notification could not be delivered.", [
                'notification' => get_class($notification),
                'host'         => parse_url($request['url'], PHP_URL_HOST),
                'error'        => self::redact($e->getMessage()),
            ]);
        }
    }

    /**
     * Strip secrets from an error message before it is logged. HTTP client
     * errors include the full request URL, which for webhooks is itself the
     * credential, and for Telegram contains the bot token.
     */
    public static function redact(string $message): string
    {
        $message = (string) preg_replace('~\b(https?://[^/\s?#]+)[^\s]*~i', '$1/[redacted]', $message);

        return (string) preg_replace('~\bbot\d+:[A-Za-z0-9_-]+~', 'bot[redacted]', $message);
    }

    /**
     * Build the outgoing request, or return null when this channel has not
     * been configured (no webhook URL, no bot token, and so on). The default
     * implementation covers a plain "webhook URL plus JSON body" channel,
     * which is all Slack, Discord, Teams, and the generic webhook need.
     *
     * `routed` is true when the URL came from the notifiable rather than from
     * config, which means it must be validated before use.
     *
     * @param array<string, mixed> $payload
     * @return array{url: string, payload: array<string, mixed>, routed?: bool}|null
     */
    protected function buildRequest(object $notifiable, array $payload): ?array
    {
        if (method_exists($notifiable, 'routeNotificationFor')) {
            $route = $notifiable->routeNotificationFor($this->routeKey());

            if (! blank($route)) {
                return ['url' => (string) $route, 'payload' => $payload, 'routed' => true];
            }
        }

        $webhookUrl = config("sentinel-log.channels.{$this->configKey()}.webhook_url");

        if (blank($webhookUrl)) {
            return null;
        }

        return ['url' => (string) $webhookUrl, 'payload' => $payload, 'routed' => false];
    }

    /**
     * Hosts a per-notifiable URL may point to for this channel. Empty allows
     * any public host.
     *
     * @return list<string>
     */
    protected function allowedHosts(): array
    {
        return array_values(array_filter((array) config("sentinel-log.channels.{$this->configKey()}.allowed_hosts", [])));
    }

    /**
     * Make cURL connect to the IP that WebhookUrlGuard validated, so a DNS
     * answer that changes between the check and the request (DNS rebinding)
     * can't redirect it. TLS still verifies the certificate for the real host.
     *
     * @param array{host: string, port: int, ip: string} $target
     * @return array<string, mixed>
     */
    protected function pinTo(array $target): array
    {
        if (! defined('CURLOPT_RESOLVE')) {
            return [];
        }

        $ip = str_contains($target['ip'], ':') ? "[{$target['ip']}]" : $target['ip'];

        return ['curl' => [CURLOPT_RESOLVE => ["{$target['host']}:{$target['port']}:{$ip}"]]];
    }

    protected function timeout(): int
    {
        return (int) config("sentinel-log.channels.{$this->configKey()}.timeout", 3);
    }
}
