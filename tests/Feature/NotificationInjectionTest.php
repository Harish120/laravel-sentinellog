<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\LocationVerification;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Notifications\FailedLoginAttempt;
use Harryes\SentinelLog\Notifications\NewDeviceLogin;
use Harryes\SentinelLog\Notifications\NewLocationLogin;
use Harryes\SentinelLog\Notifications\SessionHijackingDetected;
use Illuminate\Support\Str;

const PHISHING_LINK   = '[Your account is locked, verify here](https://evil.example/login)';
const REAL_USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

/**
 * @param array<string, mixed> $location
 */
function hostileLog(mixed $user, string $userAgent = PHISHING_LINK, array $location = ['city' => 'Paris', 'country' => 'France']): AuthenticationLog
{
    return AuthenticationLog::create([
        'authenticatable_id'   => $user->id,
        'authenticatable_type' => get_class($user),
        'event_name'           => 'failed',
        'ip_address'           => '1.2.3.4',
        'is_successful'        => false,
        'event_at'             => now(),
        'device_info'          => ['browser' => $userAgent, 'platform' => 'Windows'],
        'location'             => $location,
    ]);
}

function renderedMail(object $notification, mixed $user): string
{
    return (string) $notification->toMail($user)->render();
}

it('does not turn an attacker-controlled User-Agent into a link in the failed login email', function () {
    $user = makeUser();
    $html = renderedMail(new FailedLoginAttempt(hostileLog($user), 3), $user);

    expect($html)->not->toContain('href="https://evil.example')
        ->and($html)->not->toContain('evil.example')
        ->and($html)->not->toContain('Your account is locked');
});

it('describes the device with a fixed label instead of the raw User-Agent', function () {
    $user = makeUser();
    $html = renderedMail(new NewDeviceLogin(hostileLog($user, REAL_USER_AGENT)), $user);

    expect($html)->toContain('Chrome on Windows')
        ->and($html)->not->toContain('AppleWebKit');
});

it('escapes markdown links injected through location data in every email', function () {
    $user     = makeUser();
    $location = ['city' => PHISHING_LINK, 'country' => 'France'];

    $token = Str::random(64);
    $verification = LocationVerification::create([
        'authenticatable_type' => get_class($user),
        'authenticatable_id'   => $user->id,
        'token'                => LocationVerification::hashToken($token),
        'ip_address'           => '1.2.3.4',
        'location'             => $location,
        'expires_at'           => now()->addMinutes(30),
    ])->withPlainToken($token);
    $session = SentinelSession::create([
        'authenticatable_id'   => $user->id,
        'authenticatable_type' => get_class($user),
        'session_id'           => Str::random(40),
        'ip_address'           => '1.2.3.4',
        'location'             => $location,
        'last_activity'        => now(),
    ]);

    $emails = [
        renderedMail(new FailedLoginAttempt(hostileLog($user, REAL_USER_AGENT, $location), 3), $user),
        renderedMail(new NewDeviceLogin(hostileLog($user, REAL_USER_AGENT, $location)), $user),
        renderedMail(new NewLocationLogin($verification), $user),
        renderedMail(new SessionHijackingDetected($session, PHISHING_LINK), $user),
    ];

    foreach ($emails as $html) {
        expect($html)->not->toContain('href="https://evil.example')
            ->and($html)->toContain('evil[.]example');
    }
});

it('escapes Slack link and mention syntax', function () {
    $user = makeUser();
    $log  = hostileLog($user, REAL_USER_AGENT, ['city' => '<!channel> <https://evil.example|Reset password>', 'country' => 'France']);
    $text = (new NewDeviceLogin($log))->toSlack($user)->toArray()['text'];

    expect($text)->not->toContain('<!channel>')
        ->and($text)->not->toContain('<https://')
        ->and($text)->toContain('&lt;!channel&gt;');
});

it('stops Discord alerts from pinging anyone or rendering masked links', function () {
    $user    = makeUser();
    $log     = hostileLog($user, REAL_USER_AGENT, ['city' => '@everyone ' . PHISHING_LINK, 'country' => 'France']);
    $payload = (new NewDeviceLogin($log))->toDiscord($user)->toArray();

    expect($payload['allowed_mentions'])->toBe(['parse' => []])
        ->and($payload['content'])->not->toContain('](https://')
        ->and($payload['content'])->toContain('\[');
});

it('keeps injected values on one line in plain-text Telegram alerts', function () {
    $user = makeUser();
    $log  = hostileLog($user, REAL_USER_AGENT, ['city' => "Paris\n\nURGENT: reset your password at https://evil.example", 'country' => 'France']);
    $text = (new NewDeviceLogin($log))->toTelegram($user)->toArray()['text'];

    expect($text)->toContain('Location: Paris URGENT: reset your password at hxxps[://]evil[.]example, France')
        ->and(substr_count($text, "\n"))->toBe(4);
});

it('still shows normal values unchanged', function () {
    $user = makeUser();
    $html = renderedMail(new FailedLoginAttempt(hostileLog($user, REAL_USER_AGENT), 3), $user);

    expect($html)->toContain('1.2.3.4')
        ->and($html)->toContain('Paris, France');
});
