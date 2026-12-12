<?php

declare(strict_types=1);

use Harryes\SentinelLog\Channels\CustomWebhookChannel;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\LocationVerification;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Notifications\SessionHijackingDetected;
use Harryes\SentinelLog\Support\SessionReference;
use Illuminate\Http\Client\Request as HttpRequest;
use Illuminate\Support\Facades\Http;

const REAL_SESSION_ID = 'Zk3vQ9wPq1LmN8xRt5YbC2dHs7JfA0uEoGiK4nWa';
const DEVICE_TOKEN = 'device-token-device-token-device-token-device-token-device-tok';

function hijackAlert(): SessionHijackingDetected
{
    return new SessionHijackingDetected(new SentinelSession([
        'session_id'    => REAL_SESSION_ID,
        'ip_address'    => '203.0.113.66',
        'device_info'   => ['token' => DEVICE_TOKEN, 'platform' => 'Linux'],
        'location'      => ['city' => 'Nowhere', 'country' => 'Nowhere'],
        'last_activity' => now(),
    ]), 'Session used from a different device');
}

// toArray() is also what the database channel stores in the notifications table.
it('does not put the session id in the hijacking alert payload', function () {
    $payload = hijackAlert()->toArray(makeUser());

    expect(json_encode($payload))->not->toContain(REAL_SESSION_ID)
        ->and($payload)->not->toHaveKey('session_id')
        ->and($payload['session_ref'])->toBe(SessionReference::for(REAL_SESSION_ID));
});

it('does not send the session id to a custom webhook', function () {
    Http::fake();
    config(['sentinel-log.channels.webhook.webhook_url' => 'https://hooks.example.com/sentinel']);

    app(CustomWebhookChannel::class)->send(makeUser(), hijackAlert());

    Http::assertSent(fn (HttpRequest $request) => ! str_contains($request->body(), REAL_SESSION_ID));
    Http::assertSentCount(1);
});

it('gives each session a stable reference that is not the session id', function () {
    $ref = SessionReference::for(REAL_SESSION_ID);

    expect($ref)->toBe(SessionReference::for(REAL_SESSION_ID))
        ->and($ref)->not->toBe(SessionReference::for('another-session-id'))
        ->and($ref)->toHaveLength(16)
        ->and(REAL_SESSION_ID)->not->toContain((string) $ref)
        ->and(SessionReference::for(null))->toBeNull()
        ->and(SessionReference::for(''))->toBeNull();
});

it('keeps session ids and device tokens out of serialized models', function (string $model, array $attributes) {
    $user = makeUser();
    $record = $model::create($attributes + [
        'authenticatable_id'   => $user->id,
        'authenticatable_type' => get_class($user),
        'session_id'           => REAL_SESSION_ID,
        'ip_address'           => '198.51.100.7',
        'device_info'          => ['token' => DEVICE_TOKEN, 'platform' => 'Linux'],
    ])->fresh();

    $json = $record->toJson();

    expect($json)->not->toContain(REAL_SESSION_ID)
        ->and($json)->not->toContain(DEVICE_TOKEN)
        ->and($record->toArray()['device_info'])->toBe(['platform' => 'Linux'])
        // Still readable in code, and serializable on purpose.
        ->and($record->session_id)->toBe(REAL_SESSION_ID)
        ->and($record->device_info['token'])->toBe(DEVICE_TOKEN)
        ->and($record->makeVisible('session_id')->toArray()['session_id'])->toBe(REAL_SESSION_ID);
})->with([
    'authentication log' => [AuthenticationLog::class, ['event_name' => 'login', 'is_successful' => true, 'event_at' => now()]],
    'tracked session'    => [SentinelSession::class, ['last_activity' => now()]],
    'location check'     => [LocationVerification::class, ['token' => 'link-token', 'expires_at' => now()->addHour()]],
]);

it('keeps the trust/deny link token out of a serialized location check', function () {
    $user = makeUser();
    $record = LocationVerification::create([
        'authenticatable_id'   => $user->id,
        'authenticatable_type' => get_class($user),
        'token'                => 'secret-link-token',
        'session_id'           => REAL_SESSION_ID,
        'ip_address'           => '198.51.100.7',
        'expires_at'           => now()->addHour(),
    ]);

    expect($record->toJson())->not->toContain('secret-link-token');
});
