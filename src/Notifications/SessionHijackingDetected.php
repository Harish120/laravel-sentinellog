<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Notifications;

use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Notifications\Messages\DiscordMessage;
use Harryes\SentinelLog\Notifications\Messages\SlackMessage;
use Harryes\SentinelLog\Notifications\Messages\TeamsMessage;
use Harryes\SentinelLog\Notifications\Messages\TelegramMessage;
use Harryes\SentinelLog\Support\NotificationFormatter;
use Harryes\SentinelLog\Support\SessionReference;
use Illuminate\Bus\Queueable;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

class SessionHijackingDetected extends Notification
{
    use Queueable;

    public function __construct(
        protected SentinelSession $session,
        protected string $reason
    ) {}

    /**
     * @return array<int, string>
     */
    public function via(object $notifiable): array
    {
        return config('sentinel-log.notifications.session_hijacking.channels', ['mail']);
    }

    public function toMail(object $notifiable): MailMessage
    {
        $location = $this->session->location ?? [];
        $city     = NotificationFormatter::markdown($location['city'] ?? null);
        $country  = NotificationFormatter::markdown($location['country'] ?? null);
        $ip       = NotificationFormatter::markdown($this->session->ip_address);
        $reason   = NotificationFormatter::markdown($this->reason, maxLength: 200);
        $device   = NotificationFormatter::device($this->session->device_info);

        return (new MailMessage)
            ->subject('Potential Session Hijacking Detected')
            ->line('We detected suspicious activity on your account.')
            ->line("**Reason:** {$reason}")
            ->line("**IP Address:** {$ip}")
            ->line("**Location:** {$city}, {$country}")
            ->line("**Device:** {$device}")
            ->line('**Last Activity:** ' . NotificationFormatter::time($this->session->last_activity))
            ->action('Review Sessions', url('/'));
    }

    public function toSlack(object $notifiable): SlackMessage
    {
        return (new SlackMessage)->text($this->chatAlertText('slack'));
    }

    public function toTeams(object $notifiable): TeamsMessage
    {
        return (new TeamsMessage)->text($this->chatAlertText('markdown'));
    }

    public function toTelegram(object $notifiable): TelegramMessage
    {
        return (new TelegramMessage)->text($this->chatAlertText('plain'));
    }

    public function toDiscord(object $notifiable): DiscordMessage
    {
        $location = $this->session->location ?? [];
        $city     = NotificationFormatter::markdown($location['city'] ?? null);
        $country  = NotificationFormatter::markdown($location['country'] ?? null);
        $ip       = NotificationFormatter::markdown($this->session->ip_address);
        $reason   = NotificationFormatter::markdown($this->reason, maxLength: 200);

        return (new DiscordMessage)->content(
            "**Possible session hijacking detected**\n" .
            "Reason: {$reason}\n" .
            "IP: {$ip}\n" .
            "Location: {$city}, {$country}\n" .
            'Last activity: ' . NotificationFormatter::time($this->session->last_activity)
        );
    }

    /**
     * @param 'slack'|'markdown'|'plain' $format how request-derived values are escaped
     */
    protected function chatAlertText(string $format): string
    {
        $location = $this->session->location ?? [];
        $city     = NotificationFormatter::{$format}($location['city'] ?? null);
        $country  = NotificationFormatter::{$format}($location['country'] ?? null);
        $ip       = NotificationFormatter::{$format}($this->session->ip_address);
        $reason   = NotificationFormatter::{$format}($this->reason, maxLength: 200);

        return "Possible session hijacking detected.\n" .
            "Reason: {$reason}\n" .
            "IP: {$ip}\n" .
            "Location: {$city}, {$country}\n" .
            'Last activity: ' . NotificationFormatter::time($this->session->last_activity);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(object $notifiable): array
    {
        return [
            'event'       => 'session_hijacking',
            'session_ref' => SessionReference::for($this->session->session_id),
            'ip_address'  => $this->session->ip_address,
            'location'    => $this->session->location,
            'reason'      => $this->reason,
        ];
    }
}
