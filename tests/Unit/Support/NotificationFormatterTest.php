<?php

declare(strict_types=1);

use Harryes\SentinelLog\Support\NotificationFormatter;

describe('NotificationFormatter::device', function () {
    it('maps real user agents to a fixed label', function (string $userAgent, ?string $platform, string $expected) {
        expect(NotificationFormatter::device(['browser' => $userAgent, 'platform' => $platform]))->toBe($expected);
    })->with([
        'chrome'  => ['Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/120.0 Safari/537.36', 'Windows', 'Chrome on Windows'],
        'edge'    => ['Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537.36 Edg/120.0', 'Windows', 'Edge on Windows'],
        'firefox' => ['Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0', 'Linux', 'Firefox on Linux'],
        'safari'  => ['Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Version/17.0 Mobile Safari/604.1', 'iOS', 'Safari on iOS'],
        'opera'   => ['Mozilla/5.0 Chrome/120.0 Safari/537.36 OPR/106.0', 'MacOS', 'Opera on MacOS'],
        'unknown' => ['curl/8.4.0', null, 'Unknown device'],
    ]);

    it('ignores a platform value outside the known list', function () {
        expect(NotificationFormatter::device(['browser' => 'curl/8', 'platform' => '[click](https://evil.example)']))
            ->toBe('Unknown device');
    });

    it('handles missing device info', function () {
        expect(NotificationFormatter::device(null))->toBe('Unknown device');
    });
});

describe('NotificationFormatter::plain', function () {
    it('removes newlines, control and invisible characters', function () {
        expect(NotificationFormatter::plain("Pa\u{202E}ris\u{200B}\n\tFrance\x07"))->toBe('Pa ris France');
    });

    it('truncates long values', function () {
        expect(NotificationFormatter::plain(str_repeat('a', 300), maxLength: 10))->toBe('aaaaaaaaa…');
    });

    it('falls back for empty or non-scalar values', function () {
        expect(NotificationFormatter::plain(null))->toBe('Unknown')
            ->and(NotificationFormatter::plain('   '))->toBe('Unknown')
            ->and(NotificationFormatter::plain(['x']))->toBe('Unknown');
    });

    it('defangs URLs and domains but leaves IPs and version numbers alone', function () {
        expect(NotificationFormatter::plain('Visit https://evil.example/x or www.evil.co'))
            ->toBe('Visit hxxps[://]evil[.]example/x or www[.]evil[.]co')
            ->and(NotificationFormatter::plain('203.0.113.7'))->toBe('203.0.113.7')
            ->and(NotificationFormatter::plain('Chrome/120.0.6099'))->toBe('Chrome/120.0.6099')
            ->and(NotificationFormatter::plain('2001:db8::1'))->toBe('2001:db8::1');
    });
});

describe('NotificationFormatter::markdown', function () {
    it('escapes link, emphasis and code syntax', function () {
        expect(NotificationFormatter::markdown('[a](b) *c* _d_ `e` ~f~ |g| <h>'))
            ->toBe('\[a\](b) \*c\* \_d\_ \`e\` \~f\~ \|g\| \<h\>');
    });
});

describe('NotificationFormatter::slack', function () {
    it('escapes the characters Slack uses for links and mentions', function () {
        expect(NotificationFormatter::slack('<!here> & <@U123>'))->toBe('&lt;!here&gt; &amp; &lt;@U123&gt;');
    });
});
