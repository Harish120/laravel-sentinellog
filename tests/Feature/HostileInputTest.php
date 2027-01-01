<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Illuminate\Support\Facades\Auth;
use Symfony\Component\HttpKernel\Exception\HttpException;

/** @param array<string, mixed> $credentials */
function hiAttempt(array $credentials): ?int
{
    try {
        Auth::attempt($credentials);
    } catch (HttpException $e) {
        return $e->getStatusCode();
    }

    return null;
}

dataset('hostile user agents', [
    'invalid UTF-8'   => ["Mozilla/5.0 \xC3\x28 \xFF\xFE"],
    'control chars'   => ["Mozilla/5.0\x00\x1B[31m\r\nX-Injected: 1"],
    'very long'       => [str_repeat('A', 20000)],
    'emoji and RTL'   => ["Mozilla/5.0 \u{202E}moc.live\u{202C} 🔥"],
]);

it('signs in and logs normally whatever the User-Agent holds', function (string $agent) {
    app('request')->headers->set('User-Agent', $agent);
    makeUser(['email' => 'user@example.com']);

    expect(hiAttempt(['email' => 'user@example.com', 'password' => 'password']))->toBeNull()
        ->and(Auth::check())->toBeTrue()
        ->and(AuthenticationLog::where('event_name', 'login')->count())->toBe(1);
})->with('hostile user agents');

it('records a failed login whatever the User-Agent holds', function (string $agent) {
    app('request')->headers->set('User-Agent', $agent);
    makeUser(['email' => 'user@example.com']);

    expect(hiAttempt(['email' => 'user@example.com', 'password' => 'wrong']))->toBeNull()
        ->and(AuthenticationLog::where('event_name', 'failed')->count())->toBe(1);
})->with('hostile user agents');

it('handles credentials that are arrays, huge or oddly cased', function () {
    makeUser(['email' => 'user@example.com']);

    expect(hiAttempt(['email' => ['user@example.com'], 'password' => 'x']))->toBeIn([null, 429])
        ->and(hiAttempt(['email' => str_repeat('a', 100000) . '@example.com', 'password' => 'x']))->toBeNull()
        ->and(hiAttempt(['email' => 'USER@EXAMPLE.COM', 'password' => 'x']))->toBeNull();
});
