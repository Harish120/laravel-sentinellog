<?php

declare(strict_types=1);

use Harryes\SentinelLog\Support\AttemptCounter;
use Illuminate\Support\Facades\Cache;

it('counts attempts and starts again after the window', function () {
    expect(AttemptCounter::hit('counter', 60))->toBe(1)
        ->and(AttemptCounter::hit('counter', 60))->toBe(2)
        ->and(AttemptCounter::hit('counter', 60))->toBe(3);

    $this->travel(61)->seconds();

    expect(AttemptCounter::hit('counter', 60))->toBe(1);
});

it('does not extend the window on later attempts', function () {
    AttemptCounter::hit('counter', 60);
    $this->travel(50)->seconds();
    AttemptCounter::hit('counter', 60);
    $this->travel(11)->seconds();

    expect(Cache::get('counter'))->toBeNull();
});

it('counts the request that creates the counter in the same step', function () {
    // A separate "create at 0" step is what lets overlapping requests lose counts.
    Cache::shouldReceive('add')->once()->with('counter', 1, 60)->andReturn(true);
    Cache::shouldReceive('increment')->never();

    expect(AttemptCounter::hit('counter', 60))->toBe(1);
});

it('gives the counter an expiry again if it ran out between the two steps', function () {
    Cache::shouldReceive('add')->once()->andReturn(false);
    Cache::shouldReceive('increment')->once()->andReturn(1);
    Cache::shouldReceive('put')->once()->with('counter', 1, 60);

    expect(AttemptCounter::hit('counter', 60))->toBe(1);
});

function lockedDatabase(): Illuminate\Database\QueryException
{
    return new Illuminate\Database\QueryException(
        'sqlite',
        'update "cache" set "value" = ?',
        [],
        new PDOException('SQLSTATE[HY000]: General error: 5 database is locked'),
    );
}

it('tries again when the cache database is busy, so a guess is never left uncounted', function () {
    // SQLite (the default database in new Laravel apps) refuses a write
    // while another request holds the lock. An attacker sending guesses in
    // parallel causes exactly that. Giving up would answer the guess
    // without counting it.
    $calls = 0;
    Cache::shouldReceive('add')->twice()->andReturn(false);
    Cache::shouldReceive('increment')->twice()->andReturnUsing(function () use (&$calls) {
        if (++$calls === 1) {
            throw lockedDatabase();
        }

        return 4;
    });

    expect(AttemptCounter::hit('counter', 60))->toBe(4);
});

it('tries again when creating the counter hits a busy database', function () {
    $calls = 0;
    Cache::shouldReceive('add')->twice()->andReturnUsing(function () use (&$calls) {
        if (++$calls === 1) {
            throw lockedDatabase();
        }

        return true;
    });
    Cache::shouldReceive('increment')->never();

    expect(AttemptCounter::hit('counter', 60))->toBe(1);
});

it('gives up after a few tries and lets the error through', function () {
    Cache::shouldReceive('add')->times(5)->andThrow(lockedDatabase());

    AttemptCounter::hit('counter', 60);
})->throws(Illuminate\Database\QueryException::class, 'database is locked');

it('does not retry errors that are not about locking', function () {
    $broken = new Illuminate\Database\QueryException('sqlite', 'select', [], new PDOException('no such table: cache'));
    Cache::shouldReceive('add')->once()->andThrow($broken);

    AttemptCounter::hit('counter', 60);
})->throws(Illuminate\Database\QueryException::class, 'no such table');
