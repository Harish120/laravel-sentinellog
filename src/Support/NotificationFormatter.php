<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Support;

/**
 * Makes request-derived values safe to put in security notifications.
 *
 * Alerts quote data an attacker controls. A failed login against someone
 * else's email address is enough to put a crafted User-Agent into a real
 * "failed login attempts" email from the real domain. Without
 * sanitising, markdown like [Verify your account](https://evil.example)
 * renders as a clickable link, and Slack/Discord syntax can ping a whole
 * channel. Every value from a request or a third party goes through one
 * of these methods for the channel it is shown in.
 */
final class NotificationFormatter
{
    private const PLATFORMS = ['Android', 'iOS', 'Windows', 'MacOS', 'Linux'];

    /**
     * Describe a device as e.g. "Chrome on Windows", using only words from a
     * fixed vocabulary. The raw User-Agent is attacker-controlled free text, so
     * it never appears in an alert. It stays in the audit log for forensics.
     *
     * @param array<string, mixed>|null $deviceInfo
     */
    public static function device(?array $deviceInfo): string
    {
        $userAgent = is_string($deviceInfo['browser'] ?? null) ? $deviceInfo['browser'] : '';
        $platform  = in_array($deviceInfo['platform'] ?? null, self::PLATFORMS, true) ? $deviceInfo['platform'] : null;

        $browser = match (true) {
            str_contains($userAgent, 'Edg/')                                         => 'Edge',
            str_contains($userAgent, 'OPR/') || str_contains($userAgent, 'Opera')    => 'Opera',
            str_contains($userAgent, 'SamsungBrowser/')                              => 'Samsung Internet',
            str_contains($userAgent, 'Firefox/') || str_contains($userAgent, 'FxiOS/') => 'Firefox',
            str_contains($userAgent, 'Chrome/') || str_contains($userAgent, 'CriOS/') => 'Chrome',
            str_contains($userAgent, 'Safari/') && str_contains($userAgent, 'Version/') => 'Safari',
            default                                                                   => null,
        };

        return match (true) {
            $browser !== null && $platform !== null => "{$browser} on {$platform}",
            $browser !== null                       => $browser,
            $platform !== null                      => "Unknown browser on {$platform}",
            default                                 => 'Unknown device',
        };
    }

    /**
     * A time as shown in alerts, with its timezone (e.g. "Fri, 01 Jan 2027
     * 10:53:54 UTC"), so readers know whose clock it is.
     */
    public static function time(\DateTimeInterface|string|null $at): string
    {
        if ($at === null || $at === '') {
            return 'Unknown';
        }

        return \Illuminate\Support\Carbon::parse($at)->format('D, d M Y H:i:s T');
    }

    /**
     * A duration in minutes as people say it: "30 minutes", "1 hour 30
     * minutes", "24 hours", "2 days".
     */
    public static function duration(int $minutes): string
    {
        $minutes = max(1, $minutes);
        $plural  = fn (int $n, string $unit): string => $n . ' ' . $unit . ($n === 1 ? '' : 's');

        if ($minutes >= 2880 && $minutes % 1440 === 0) {
            return $plural(intdiv($minutes, 1440), 'day');
        }

        $hours = intdiv($minutes, 60);
        $rest  = $minutes % 60;

        return trim(($hours > 0 ? $plural($hours, 'hour') : '') . ($rest > 0 ? ' ' . $plural($rest, 'minute') : ''));
    }

    /**
     * Plain text for channels without markup (e.g. Telegram without parse_mode).
     * Strips control and invisible characters (including bidi overrides that
     * can disguise text), collapses whitespace so a value cannot start a new
     * line, truncates, and defangs URLs so apps don't auto-link them.
     */
    public static function plain(mixed $value, string $fallback = 'Unknown', int $maxLength = 100): string
    {
        if (! is_scalar($value)) {
            return $fallback;
        }

        $text = preg_replace('/[\p{C}\s]+/u', ' ', (string) $value);
        $text = trim($text ?? '');

        if ($text === '') {
            return $fallback;
        }

        if (mb_strlen($text) > $maxLength) {
            $text = rtrim(mb_substr($text, 0, $maxLength - 1)) . '…';
        }

        return self::defang($text);
    }

    /**
     * For mail, Discord and Teams, which all render markdown.
     * Escapes the inline syntax that can create links, images, emphasis,
     * code, spoilers or tables. Line-level syntax can't occur because
     * plain() has already removed newlines.
     */
    public static function markdown(mixed $value, string $fallback = 'Unknown', int $maxLength = 100): string
    {
        return (string) preg_replace('/([\\\\`*_\[\]<>~|])/', '\\\\$1', self::plain($value, $fallback, $maxLength));
    }

    /**
     * For Slack mrkdwn, where links and mentions use angle brackets
     * (<https://x|text>, <!channel>). Slack's documented escaping is &, < and >.
     */
    public static function slack(mixed $value, string $fallback = 'Unknown', int $maxLength = 100): string
    {
        return str_replace(['&', '<', '>'], ['&amp;', '&lt;', '&gt;'], self::plain($value, $fallback, $maxLength));
    }

    /**
     * Break URLs and domain names so mail and chat clients do not turn them
     * into clickable links: https://evil.example → hxxps[://]evil[.]example.
     * Version numbers such as "Chrome/120.0" and IP addresses are left alone,
     * because the domain pattern needs letters after the dot.
     */
    private static function defang(string $text): string
    {
        $text = (string) preg_replace('~\b(h)tt(ps?)://~i', '$1xx$2[://]', $text);
        $text = (string) preg_replace('~\b(ftp|file)://~i', '$1[://]', $text);

        return (string) preg_replace('/(?<=[\p{L}\p{N}-])\.(?=\p{L}{2,63}\b)/u', '[.]', $text);
    }
}
