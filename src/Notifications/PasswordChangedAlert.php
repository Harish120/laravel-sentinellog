<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Notifications;

use Harryes\SentinelLog\Notifications\Messages\DiscordMessage;
use Harryes\SentinelLog\Notifications\Messages\SlackMessage;
use Harryes\SentinelLog\Notifications\Messages\TeamsMessage;
use Harryes\SentinelLog\Notifications\Messages\TelegramMessage;
use Harryes\SentinelLog\Support\NotificationFormatter;
use Illuminate\Bus\Queueable;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;
use Illuminate\Support\Facades\Route;

/**
 * "Your password was changed." If the user didn't change it, this is how they
 * find out their account was taken over.
 */
class PasswordChangedAlert extends Notification
{
    use Queueable;

    /**
     * @param array<string, mixed> $deviceInfo the request that changed it, from DeviceFingerprintService::describe()
     * @param bool $signedOutOthers whether the user's other sessions were signed out
     */
    public function __construct(
        protected ?string $ipAddress,
        protected array $deviceInfo,
        protected string $changedAt,
        protected bool $signedOutOthers,
    ) {}

    /**
     * @return array<int, string>
     */
    public function via(object $notifiable): array
    {
        return config('sentinel-log.notifications.password_changed.channels', ['mail']);
    }

    public function toMail(object $notifiable): MailMessage
    {
        $ip     = NotificationFormatter::markdown($this->ipAddress);
        $device = NotificationFormatter::device($this->deviceInfo);

        $mail = (new MailMessage)
            ->subject('Your password was changed')
            ->line('The password for your account was just changed.')
            ->line("**IP Address:** {$ip}")
            ->line("**Device:** {$device}")
            ->line("**Time:** {$this->changedAt}");

        if ($this->signedOutOthers) {
            $mail->line('We signed you out on your other devices.');
        }

        $mail->line("If this wasn't you, reset your password now and check your account's email address and 2FA settings.");

        return Route::has('password.request')
            ? $mail->action('Reset your password', route('password.request'))
            : $mail;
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
        return (new DiscordMessage)->content($this->chatAlertText('markdown'));
    }

    /**
     * @param 'slack'|'markdown'|'plain' $format how request-derived values are escaped
     */
    protected function chatAlertText(string $format): string
    {
        $ip     = NotificationFormatter::{$format}($this->ipAddress);
        $device = NotificationFormatter::device($this->deviceInfo);

        return "Your password was changed.\n" .
            "IP: {$ip}\n" .
            "Device: {$device}\n" .
            "Time: {$this->changedAt}" .
            ($this->signedOutOthers ? "\nYour other devices were signed out." : '');
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(object $notifiable): array
    {
        return [
            'event'             => 'password_changed',
            'ip_address'        => $this->ipAddress,
            'changed_at'        => $this->changedAt,
            'signed_out_others' => $this->signedOutOthers,
        ];
    }
}
