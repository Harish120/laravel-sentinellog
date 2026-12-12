<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\AuthenticationLog;
use Harryes\SentinelLog\Models\LocationVerification;
use Harryes\SentinelLog\Services\LocationVerificationService;

function makeVerification(mixed $user): LocationVerification
{
    return app(LocationVerificationService::class)->create(
        user: $user,
        ip: '1.2.3.4',
        location: ['city' => 'Paris', 'country' => 'France'],
        deviceInfo: [],
        userAgent: 'Pest',
        sessionId: null,
    );
}

it('verify() returns the record on first call', function () {
    $user    = makeUser();
    $record  = makeVerification($user);
    $service = app(LocationVerificationService::class);

    $result = $service->verify((string) $record->plainToken());

    expect($result)->not->toBeNull()
        ->and($result->id)->toBe($record->id)
        ->and(AuthenticationLog::where('event_name', 'location_verified')->count())->toBe(1);
});

it('verify() returns null on second call — idempotent', function () {
    $user    = makeUser();
    $record  = makeVerification($user);
    $service = app(LocationVerificationService::class);

    $service->verify((string) $record->plainToken());
    $second = $service->verify((string) $record->plainToken());

    expect($second)->toBeNull()
        ->and(AuthenticationLog::where('event_name', 'location_verified')->count())->toBe(1);
});

it('deny() returns the record on first call', function () {
    $user    = makeUser();
    $record  = makeVerification($user);
    $service = app(LocationVerificationService::class);

    $result = $service->deny((string) $record->plainToken());

    expect($result)->not->toBeNull()
        ->and(AuthenticationLog::where('event_name', 'location_denied')->count())->toBe(1);
});

it('deny() returns null on second call — idempotent', function () {
    $user    = makeUser();
    $record  = makeVerification($user);
    $service = app(LocationVerificationService::class);

    $service->deny((string) $record->plainToken());
    $second = $service->deny((string) $record->plainToken());

    expect($second)->toBeNull()
        ->and(AuthenticationLog::where('event_name', 'location_denied')->count())->toBe(1);
});

it('cannot verify after already denied', function () {
    $user    = makeUser();
    $record  = makeVerification($user);
    $service = app(LocationVerificationService::class);

    $service->deny((string) $record->plainToken());
    $result = $service->verify((string) $record->plainToken());

    expect($result)->toBeNull();
});

it('returns null for an expired token', function () {
    $user    = makeUser();
    $record  = makeVerification($user);
    $record->update(['expires_at' => now()->subMinute()]); // already expired
    $service = app(LocationVerificationService::class);

    expect($service->verify((string) $record->plainToken()))->toBeNull()
        ->and($service->deny((string) $record->plainToken()))->toBeNull();
});
