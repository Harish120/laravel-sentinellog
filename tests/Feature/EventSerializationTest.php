<?php

declare(strict_types=1);

use Harryes\SentinelLog\Events\SessionHijacked;
use Harryes\SentinelLog\Models\AuthenticationLog;
use Illuminate\Queue\SerializesModels;

/*
 * Apps may queue their listeners. A queued event is serialized into the jobs
 * table or Redis, so it must hold model references, not the models: those
 * carry session IDs, password hashes and 2FA secrets.
 */

it('serializes every security event with model references only', function () {
    $events = glob(__DIR__ . '/../../src/Events/*.php');

    foreach ($events as $file) {
        $class = 'Harryes\\SentinelLog\\Events\\' . basename($file, '.php');

        if (interface_exists($class)) {
            continue;
        }

        expect(in_array(SerializesModels::class, class_uses($class), true))->toBeTrue("{$class} should use SerializesModels");
    }
});

it('keeps session IDs and password hashes out of a queued event', function () {
    $user = makeUser();
    $log  = AuthenticationLog::create([
        'authenticatable_id'   => $user->id,
        'authenticatable_type' => $user::class,
        'session_id'           => 'the-real-session-id-of-the-victim',
        'event_name'           => 'hijacking_detected',
        'ip_address'           => '203.0.113.66',
        'is_successful'        => false,
        'event_at'             => now(),
    ]);

    $payload = serialize(new SessionHijacked($user, $log, 'Session used from a different device'));

    expect($payload)->not->toContain('the-real-session-id-of-the-victim')
        ->and($payload)->not->toContain($user->password);

    // The listener still gets the full models back.
    $event = unserialize($payload);
    expect($event->user->is($user))->toBeTrue()
        ->and($event->log->session_id)->toBe('the-real-session-id-of-the-victim')
        ->and($event->reason)->toBe('Session used from a different device');
});
