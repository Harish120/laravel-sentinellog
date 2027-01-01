<?php

declare(strict_types=1);

use Harryes\SentinelLog\Services\TwoFactorAuthenticationService;

it('names the app in authenticator apps by default', function () {
    config(['app.name' => 'My Shop']);

    $url = app(TwoFactorAuthenticationService::class)->getQrCodeUrl('JBSWY3DPEHPK3PXP', 'ann@example.com');

    expect($url)->toStartWith('otpauth://totp/My%20Shop%3Aann%40example.com?')
        ->and($url)->toContain('issuer=My%20Shop')
        ->and($url)->toContain('secret=JBSWY3DPEHPK3PXP');
});

it('uses the issuer it is given', function () {
    $url = app(TwoFactorAuthenticationService::class)->getQrCodeUrl('JBSWY3DPEHPK3PXP', 'ann@example.com', 'Acme');

    expect($url)->toStartWith('otpauth://totp/Acme%3Aann%40example.com?')
        ->and($url)->toContain('issuer=Acme');
});
