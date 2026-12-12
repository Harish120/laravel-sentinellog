<?php

declare(strict_types=1);

namespace Harryes\SentinelLog\Support;

use Closure;
use InvalidArgumentException;

/**
 * Validates webhook URLs that may come from users, to prevent server-side
 * request forgery (SSRF).
 *
 * A per-user destination (routeNotificationForSlack() and friends) is often
 * stored from user input. Without checks, a user could point it at
 * http://169.254.169.254/ (cloud credentials), localhost admin panels or
 * other internal services, and the server would POST to them on every alert.
 *
 * A URL is accepted only if it uses HTTPS, has no embedded credentials,
 * matches the channel's host allowlist (when one is configured), and its
 * host resolves exclusively to public IP addresses. The resolved address is
 * returned so the caller can pin the connection to it, which closes the
 * window for DNS rebinding between this check and the request.
 */
final class WebhookUrlGuard
{
    /** @var (Closure(string): list<string>)|null */
    private static ?Closure $resolver = null;

    /**
     * Swap the DNS resolver, for tests. Pass null to restore the real one.
     *
     * @param (Closure(string): list<string>)|null $resolver
     */
    public static function resolveUsing(?Closure $resolver): void
    {
        self::$resolver = $resolver;
    }

    /**
     * @param list<string> $allowedHosts exact hosts, or "*.example.com" for subdomains; empty allows any public host
     * @return array{host: string, port: int, ip: string}
     *
     * @throws InvalidArgumentException when the URL is not safe to call; the message never contains the full URL
     */
    public static function check(string $url, array $allowedHosts = []): array
    {
        $parts = parse_url($url);

        if ($parts === false || ! isset($parts['host'])) {
            throw new InvalidArgumentException('the URL is not valid');
        }

        $host = strtolower(trim($parts['host'], '[]'));

        if (strtolower($parts['scheme'] ?? '') !== 'https') {
            throw new InvalidArgumentException("only https URLs are allowed (host {$host})");
        }

        if (isset($parts['user']) || isset($parts['pass'])) {
            throw new InvalidArgumentException("URLs with embedded credentials are not allowed (host {$host})");
        }

        if ($allowedHosts !== [] && ! self::hostIsAllowed($host, $allowedHosts)) {
            throw new InvalidArgumentException("host {$host} is not in this channel's allowed_hosts");
        }

        $ips = filter_var($host, FILTER_VALIDATE_IP) !== false ? [$host] : self::resolve($host);

        if ($ips === []) {
            throw new InvalidArgumentException("host {$host} does not resolve");
        }

        // Every answer must be public. Otherwise a host with one public and one
        // private record could still reach the internal network.
        foreach ($ips as $ip) {
            if (! self::isPublicIp($ip)) {
                throw new InvalidArgumentException("host {$host} resolves to a private or reserved address");
            }
        }

        return [
            'host' => $host,
            'port' => (int) ($parts['port'] ?? 443),
            'ip'   => $ips[0],
        ];
    }

    public static function isPublicIp(string $ip): bool
    {
        return filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        ) !== false
            // Not covered by PHP's private/reserved flags:
            && ! self::inCidr($ip, '100.64.0.0/10')             // carrier-grade NAT, often internal
            && ! str_starts_with(strtolower($ip), '::ffff:');   // IPv4-mapped IPv6 could smuggle a private v4 address
    }

    /**
     * @param list<string> $allowedHosts
     */
    private static function hostIsAllowed(string $host, array $allowedHosts): bool
    {
        foreach ($allowedHosts as $allowed) {
            $allowed = strtolower(trim($allowed));

            if ($allowed === $host) {
                return true;
            }

            if (str_starts_with($allowed, '*.') && str_ends_with($host, substr($allowed, 1))) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return list<string>
     */
    private static function resolve(string $host): array
    {
        if (self::$resolver !== null) {
            return (self::$resolver)($host);
        }

        $ips = gethostbynamel($host) ?: [];

        $records = @dns_get_record($host, DNS_AAAA) ?: [];
        foreach ($records as $record) {
            if (isset($record['ipv6'])) {
                $ips[] = $record['ipv6'];
            }
        }

        return array_values(array_unique($ips));
    }

    private static function inCidr(string $ip, string $cidr): bool
    {
        [$subnet, $bits] = explode('/', $cidr);

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            return false;
        }

        $mask = -1 << (32 - (int) $bits);

        return (ip2long($ip) & $mask) === (ip2long($subnet) & $mask);
    }
}
