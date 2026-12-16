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
