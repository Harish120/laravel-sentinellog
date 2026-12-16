<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\SentinelSession;
use Harryes\SentinelLog\Services\DeviceFingerprintService;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Tests\Fixtures\User;

beforeEach(function () {
    config([
        'app.key'                               => 'base64:' . base64_encode(random_bytes(32)),
        'auth.providers.users.model'            => User::class,
        'sentinel-log.brute_force.enabled'      => true,
        'sentinel-log.brute_force.threshold'    => 3,
        'sentinel-log.brute_force.ip_threshold' => 50,
        'sentinel-log.brute_force.allowlist'    => [],
    ]);

    Route::middleware('web')->post('/test-login', fn () => Auth::attempt(request()->only('email', 'password'))
        ? response('in')
        : response('bad', 422));
    Route::middleware('web')->get('/test-me', fn () => Auth::check() ? 'in' : 'out');
});

dataset('malformed headers', [
    'invalid UTF-8 User-Agent'      => [['User-Agent' => "Mozilla \xff\xfe"]],
    'truncated UTF-8 User-Agent'    => [['User-Agent' => "Mozilla \xe2\x82"]],
    'invalid UTF-8 Accept-Language' => [['Accept-Language' => "en\xff"]],
    'invalid UTF-8 Accept-Encoding' => [['Accept-Encoding' => "gzip\xff"]],
]);

it('throttles and logs guesses sent with malformed headers', function (array $headers) {
    makeUser(['email' => 'victim@example.com']);

    $statuses = array_map(fn () => $this->withHeaders($headers)
        ->post('/test-login', ['email' => 'victim@example.com', 'password' => 'wrong'])
        ->getStatusCode(), range(1, 4));

    expect($statuses)->toBe([422, 422, 429, 429])
        ->and(AuthenticationLog::where('event_name', 'failed')->count())->toBe(3);

    $this->withHeaders($headers)
        ->post('/test-login', ['email' => 'victim@example.com', 'password' => 'password'])
        ->assertStatus(429);
    Auth::forgetGuards();
    expect($this->get('/test-me')->getContent())->toBe('out');
})->with('malformed headers');

it('tracks and logs a successful login sent with malformed headers', function (array $headers) {
    makeUser(['email' => 'victim@example.com']);

    $this->withHeaders($headers)
        ->post('/test-login', ['email' => 'victim@example.com', 'password' => 'password'])
        ->assertOk();

    expect(SentinelSession::count())->toBe(1)
        ->and(AuthenticationLog::where('event_name', 'login')->count())->toBe(1);
})->with('malformed headers');

it('cleans stored header values without changing valid ones', function () {
    $valid = 'Mozilla/5.0 (Ünïcode; 日本) Chrome/140';

    expect(DeviceFingerprintService::limit($valid))->toBe($valid)
        ->and(DeviceFingerprintService::limit(null))->toBeNull()
        ->and(mb_check_encoding((string) DeviceFingerprintService::limit("a\xffb"), 'UTF-8'))->toBeTrue()
        ->and(DeviceFingerprintService::limit("a\0b"))->toBe('ab');
});

it('still counts a failed attempt when recording it fails', function () {
    // Stands in for any failure while logging or alerting: database, mail server...
    AuthenticationLog::creating(fn () => throw new RuntimeException('log storage is down'));
    makeUser(['email' => 'victim@example.com']);

    $statuses = array_map(fn () => $this
        ->post('/test-login', ['email' => 'victim@example.com', 'password' => 'wrong'])
        ->getStatusCode(), range(1, 4));

    expect($statuses)->toBe([422, 422, 429, 429]);
});

it('does not leave a user signed in when the login could not be recorded', function () {
    AuthenticationLog::creating(fn () => throw new RuntimeException('log storage is down'));
    makeUser(['email' => 'victim@example.com']);

    $this->post('/test-login', ['email' => 'victim@example.com', 'password' => 'password'])->assertStatus(500);

    Auth::forgetGuards(); // the next request starts from what the session holds
    expect($this->get('/test-me')->getContent())->toBe('out')
        ->and(SentinelSession::count())->toBe(0);
});

it('does not block a login because an alert could not be delivered', function () {
    $user = makeUser(['email' => 'victim@example.com']);
    AuthenticationLog::create([
        'authenticatable_id' => $user->id, 'authenticatable_type' => $user::class, 'event_name' => 'login',
        'is_successful' => true, 'device_info' => ['token' => 'another-device'], 'event_at' => now()->subDay(),
    ]);
    config(['sentinel-log.notifications.new_device.enabled' => true]);
    $attempted = false;
    Event::listen(\Illuminate\Notifications\Events\NotificationSending::class, function () use (&$attempted) {
        $attempted = true;

        throw new RuntimeException('mail server is down');
    });

    $this->post('/test-login', ['email' => 'victim@example.com', 'password' => 'password'])->assertOk();

    expect($attempted)->toBeTrue()
        ->and($this->get('/test-me')->getContent())->toBe('in');
});
