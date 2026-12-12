<?php

declare(strict_types=1);

use Harryes\SentinelLog\Models\LocationVerification;
use Harryes\SentinelLog\Notifications\NewLocationLogin;
use Harryes\SentinelLog\Services\LocationVerificationService;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Str;

function newVerification(mixed $user): LocationVerification
{
    return app(LocationVerificationService::class)->create(
        user: $user,
        ip: '198.51.100.7',
        location: ['city' => 'Paris', 'country' => 'France'],
        deviceInfo: [],
        userAgent: 'Pest',
        sessionId: null,
    );
}

it('stores only the hash of the location link token', function () {
    $record = newVerification(makeUser());
    $token  = $record->plainToken();

    expect($token)->toBeString()->toHaveLength(64)
        ->and(LocationVerification::first()->token)->toBe(hash('sha256', $token))
        ->and(LocationVerification::where('token', $token)->exists())->toBeFalse();
});

it('accepts the token from the link', function (string $action) {
    $record  = newVerification(makeUser());
    $service = app(LocationVerificationService::class);

    expect($service->findPending((string) $record->plainToken()))->not->toBeNull()
        ->and($service->{$action}((string) $record->plainToken()))->not->toBeNull();
})->with(['verify', 'deny']);

it('refuses the stored hash used as a token, as if read from a leaked table', function (string $action) {
    newVerification(makeUser());
    $leakedHash = LocationVerification::first()->token;
    $service    = app(LocationVerificationService::class);

    expect($service->findPending($leakedHash))->toBeNull()
        ->and($service->{$action}($leakedHash))->toBeNull()
        ->and(LocationVerification::first()->isPending())->toBeTrue();
})->with(['verify', 'deny']);

it('still honours links emailed before tokens were hashed', function () {
    $user  = makeUser();
    $token = Str::random(64);
    LocationVerification::create([
        'authenticatable_type' => get_class($user),
        'authenticatable_id'   => $user->id,
        'token'                => $token, // a pre-upgrade row holds the raw token
        'ip_address'           => '198.51.100.7',
        'expires_at'           => now()->addMinutes(30),
    ]);

    expect(app(LocationVerificationService::class)->verify($token))->not->toBeNull();
});

it('puts the real token, not the hash, in the alert links', function () {
    Notification::fake();
    $user   = makeUser();
    $record = newVerification($user);

    Notification::send($user, new NewLocationLogin($record));

    Notification::assertSentTo($user, NewLocationLogin::class, function (NewLocationLogin $n) use ($user, $record) {
        $mail = implode(' ', [$n->toMail($user)->actionUrl, json_encode($n->toMail($user)->toArray())]);

        return str_contains($mail, (string) $record->plainToken())
            && ! str_contains($mail, (string) $record->token);
    });
});

it('keeps working links after a queued notification reloads the record', function () {
    $user   = makeUser();
    $record = newVerification($user);

    // What the queue does: serialize, then restore the model from the database.
    $restored = unserialize(serialize(new NewLocationLogin($record)));

    expect($restored->toMail($user)->actionUrl)->toContain((string) $record->plainToken());
});

it('refuses to build an alert without the link token', function () {
    $record = newVerification(makeUser());

    new NewLocationLogin(LocationVerification::find($record->id));
})->throws(InvalidArgumentException::class);

