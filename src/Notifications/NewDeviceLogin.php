<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Notifications;

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Notifications\Messages\DiscordMessage;
use Harryes\SentinelLog\Notifications\Messages\SlackMessage;
use Harryes\SentinelLog\Notifications\Messages\TeamsMessage;
use Harryes\SentinelLog\Notifications\Messages\TelegramMessage;
use Harryes\SentinelLog\Support\NotificationFormatter;
use Illuminate\Bus\Queueable;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

class NewDeviceLogin extends Notification
{
    use Queueable;

    public function __construct(protected AuthenticationLog $log) {}

    /**
     * @return array<int, string>
     */
    public function via(object $notifiable): array
    {
        return config('sentinel-log.notifications.new_device.channels', ['mail']);
    }

    public function toMail(object $notifiable): MailMessage
    {
        $location = $this->log->location ?? [];
        $city     = NotificationFormatter::markdown($location['city'] ?? null);
        $country  = NotificationFormatter::markdown($location['country'] ?? null);
        $ip       = NotificationFormatter::markdown($this->log->ip_address);
        $device   = NotificationFormatter::device($this->log->device_info);

        return (new MailMessage)
            ->subject('New Device Login Detected')
            ->line('A login was detected from a new device.')
            ->line("**IP Address:** {$ip}")
            ->line("**Location:** {$city}, {$country}")
            ->line("**Device:** {$device}")
            ->line('**Time:** ' . NotificationFormatter::time($this->log->event_at))
            ->action('Review Activity', url('/'));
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
        $location = $this->log->location ?? [];
        $city     = NotificationFormatter::markdown($location['city'] ?? null);
        $country  = NotificationFormatter::markdown($location['country'] ?? null);
        $ip       = NotificationFormatter::markdown($this->log->ip_address);
        $device   = NotificationFormatter::device($this->log->device_info);

        return (new DiscordMessage)->content(
            "**New device login detected**\n" .
            "IP: {$ip}\n" .
            "Location: {$city}, {$country}\n" .
            "Device: {$device}\n" .
            'Time: ' . NotificationFormatter::time($this->log->event_at)
        );
    }

    /**
     * @param 'slack'|'markdown'|'plain' $format how request-derived values are escaped
     */
    protected function chatAlertText(string $format): string
    {
        $location = $this->log->location ?? [];
        $city     = NotificationFormatter::{$format}($location['city'] ?? null);
        $country  = NotificationFormatter::{$format}($location['country'] ?? null);
        $ip       = NotificationFormatter::{$format}($this->log->ip_address);
        $device   = NotificationFormatter::device($this->log->device_info);

        return "New device login detected.\n" .
            "IP: {$ip}\n" .
            "Location: {$city}, {$country}\n" .
            "Device: {$device}\n" .
            'Time: ' . NotificationFormatter::time($this->log->event_at);
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(object $notifiable): array
    {
        return [
            'event'      => 'new_device_login',
            'ip_address' => $this->log->ip_address,
            'location'   => $this->log->location,
            'event_at'   => $this->log->event_at->toDateTimeString(),
        ];
    }
}
