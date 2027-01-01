<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Notifications\NewDeviceLogin;
use Harryes\SentinelLog\Support\NotificationFormatter;
use Illuminate\Support\Carbon;

it('shows times with their timezone', function () {
    expect(NotificationFormatter::time(Carbon::parse('2027-01-01 10:53:54', 'UTC')))->toBe('Fri, 01 Jan 2027 10:53:54 UTC')
        ->and(NotificationFormatter::time(null))->toBe('Unknown');
});

it('puts the timezone in alert emails', function () {
    $log = new AuthenticationLog(['event_at' => Carbon::parse('2027-01-01 10:53:54', 'UTC'), 'ip_address' => '203.0.113.9']);

    $lines = implode("\n", (new NewDeviceLogin($log))->toMail(makeUser())->introLines);

    expect($lines)->toContain('**Time:** Fri, 01 Jan 2027 10:53:54 UTC');
});
