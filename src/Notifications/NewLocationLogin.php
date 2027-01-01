<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Notifications;

use Harryes\SentinelLog\Models\LocationVerification;
use Harryes\SentinelLog\Notifications\Messages\DiscordMessage;
use Harryes\SentinelLog\Notifications\Messages\SlackMessage;
use Harryes\SentinelLog\Notifications\Messages\TeamsMessage;
use Harryes\SentinelLog\Notifications\Messages\TelegramMessage;
use Harryes\SentinelLog\Support\NotificationFormatter;
use Illuminate\Bus\Queueable;
use Illuminate\Notifications\Messages\MailMessage;
use Illuminate\Notifications\Notification;

class NewLocationLogin extends Notification
{
    use Queueable;

    /**
     * The link token. Kept on the notification itself because the record
     * stores only its hash, and a queued notification reloads the record.
     */
    protected string $token;

    public function __construct(protected LocationVerification $verification, ?string $token = null)
    {
        $token ??= $verification->plainToken();

        if ($token === null || $token === '') {
            throw new \InvalidArgumentException(
                'NewLocationLogin needs the plain link token: pass the record returned by LocationVerificationService::create().'
            );
        }

        $this->token = $token;
    }

    /**
     * @return array<int, string>
     */
    public function via(object $notifiable): array
    {
        return config('sentinel-log.location_verification.channels', ['mail']);
    }

    public function toMail(object $notifiable): MailMessage
    {
        $location = $this->verification->location ?? [];
        $city = NotificationFormatter::markdown($location['city'] ?? null);
        $country = NotificationFormatter::markdown($location['country'] ?? null);
        $ip = NotificationFormatter::markdown($this->verification->ip_address);

        $verifyUrl = route('sentinel-log.location.verify', $this->token);
        $denyUrl = route('sentinel-log.location.deny', $this->token);
        $expiresIn = config('sentinel-log.location_verification.token_ttl', 30);

        // Laravel's MailMessage only renders the LAST ->action() call in the default
        // template. Using two ->action() calls silently drops the first button.
        // The deny action is the security-critical CTA and gets the primary button.
        // The verify link is presented as inline text so both are always visible.
        return (new MailMessage)
            ->subject('New Login Location Detected')
            ->greeting('Security Alert')
            ->line('We detected a login to your account from a new location.')
            ->line("**Location:** {$city}, {$country}")
            ->line("**IP Address:** {$ip}")
            ->line("**Time:** " . NotificationFormatter::time($this->verification->created_at))
            ->line("If this was you, [click here to confirm the login]({$verifyUrl}).")
            ->line('If you did **not** log in, click the button below to immediately revoke this session.')
            ->action('No, deny this login', $denyUrl)
            ->line("Both links expire in {$expiresIn} minutes.")
            ->salutation('The Security Team');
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
        $location = $this->verification->location ?? [];
        $city = NotificationFormatter::markdown($location['city'] ?? null);
        $country = NotificationFormatter::markdown($location['country'] ?? null);
        $ip = NotificationFormatter::markdown($this->verification->ip_address);

        $verifyUrl = route('sentinel-log.location.verify', $this->token);
        $denyUrl = route('sentinel-log.location.deny', $this->token);

        return (new DiscordMessage)->content(
            "**New login location detected**\n" .
            "Location: {$city}, {$country}\n" .
            "IP: {$ip}\n" .
            "Time: " . NotificationFormatter::time($this->verification->created_at) . "\n" .
            "This was me: {$verifyUrl}\n" .
            "Not me, revoke this session: {$denyUrl}"
        );
    }

    /**
     * @param 'slack'|'markdown'|'plain' $format how request-derived values are escaped
     */
    protected function chatAlertText(string $format): string
    {
        $location = $this->verification->location ?? [];
        $city = NotificationFormatter::{$format}($location['city'] ?? null);
        $country = NotificationFormatter::{$format}($location['country'] ?? null);
        $ip = NotificationFormatter::{$format}($this->verification->ip_address);

        $verifyUrl = route('sentinel-log.location.verify', $this->token);
        $denyUrl = route('sentinel-log.location.deny', $this->token);

        return "New login location detected.\n" .
            "Location: {$city}, {$country}\n" .
            "IP: {$ip}\n" .
            "Time: " . NotificationFormatter::time($this->verification->created_at) . "\n" .
            "This was me: {$verifyUrl}\n" .
            "Not me, revoke this session: {$denyUrl}";
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(object $notifiable): array
    {
        return [
            'event'           => 'new_location_login',
            'verification_id' => $this->verification->id,
            'ip_address'      => $this->verification->ip_address,
            'location'        => $this->verification->location,
            'expires_at'      => $this->verification->expires_at->toDateTimeString(),
        ];
    }
}
