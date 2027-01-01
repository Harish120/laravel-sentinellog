<?php

declare(strict_types=1);

use Harryes\SentinelLog\Services\GeolocationService;
use Illuminate\Support\Facades\Http;

it('never calls a provider when the provider URL is empty', function (?string $url) {
    Http::fake();
    config(['sentinel-log.geo_provider_url' => $url]);

    $location = app(GeolocationService::class)->getLocation('8.8.8.8');

    expect($location['country'])->toBe('Unknown');
    Http::assertNothingSent();
})->with(['empty' => [''], 'null' => [null]]);
