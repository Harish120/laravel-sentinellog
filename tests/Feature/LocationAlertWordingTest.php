<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\LocationVerification;
use Harryes\SentinelLog\Notifications\NewLocationLogin;
use Harryes\SentinelLog\Support\NotificationFormatter;
use Illuminate\Support\Str;

function locationAlertMail(): string
{
    $user  = makeUser();
    $token = Str::random(64);
    $verification = LocationVerification::create([
        'authenticatable_type' => get_class($user),
        'authenticatable_id'   => $user->id,
        'token'                => LocationVerification::hashToken($token),
        'ip_address'           => '1.2.3.4',
        'location'             => ['city' => 'Paris', 'country' => 'France'],
        'expires_at'           => now()->addDay(),
    ])->withPlainToken($token);

    return (string) (new NewLocationLogin($verification))->toMail($user)->render();
}

it('says how long the links last in words people use', function (int $minutes, string $expected) {
    config(['sentinel-log.location_verification.token_ttl' => $minutes]);

    expect(locationAlertMail())->toContain("Both links expire in {$expected}.");
})->with([
    [1, '1 minute'],
    [30, '30 minutes'],
    [60, '1 hour'],
    [90, '1 hour 30 minutes'],
    [1440, '24 hours'],
    [2880, '2 days'],
]);

it('signs the new location alert like the other alerts, with the app name', function () {
    config(['app.name' => 'Acme Shop']);

    $mail = locationAlertMail();

    expect($mail)->toContain('Acme Shop');
    expect($mail)->not->toContain('The Security Team');
});

it('formats durations', function (int $minutes, string $expected) {
    expect(NotificationFormatter::duration($minutes))->toBe($expected);
})->with([
    [0, '1 minute'],
    [2, '2 minutes'],
    [61, '1 hour 1 minute'],
    [120, '2 hours'],
    [1500, '25 hours'],
    [4320, '3 days'],
]);
