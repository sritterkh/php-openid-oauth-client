<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Http;

/**
 * Checks URLs against transport security requirements (RFC 9700, section 2.6 and RFC 8252, section 7.3).
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class UrlPolicy
{
    private const LOOPBACK_HOSTS = ['localhost', '127.0.0.1', '[::1]'];

    private function __construct() {}

    /**
     * Whether the value is an absolute http(s) URL without fragment and user information.
     */
    public static function isAbsoluteHttpUrl(string $url): bool
    {
        $parts = parse_url($url);
        if ($parts === false || !isset($parts['scheme'], $parts['host']) || $parts['host'] === '') {
            return false;
        }

        return \in_array(strtolower($parts['scheme']), ['http', 'https'], true)
            && !isset($parts['fragment'])
            && !isset($parts['user'])
            && !isset($parts['pass']);
    }

    /**
     * Whether the URL is acceptable: an absolute http(s) URL using TLS, unless TLS is not required by the policy or
     * the host is a loopback address (which cannot be reached from another machine).
     */
    public static function isSecure(string $url, bool $requireHttps): bool
    {
        if (!self::isAbsoluteHttpUrl($url)) {
            return false;
        }

        $scheme = strtolower((string) parse_url($url, \PHP_URL_SCHEME));
        if ($scheme === 'https' || !$requireHttps) {
            return true;
        }

        return \in_array(strtolower((string) parse_url($url, \PHP_URL_HOST)), self::LOOPBACK_HOSTS, true);
    }

    /**
     * Appends query parameters to a URL that may already have a query (RFC 6749, section 3.1).
     *
     * @param array<string, string> $parameters
     */
    public static function withQuery(string $url, array $parameters): string
    {
        $query = http_build_query($parameters, '', '&', \PHP_QUERY_RFC3986);
        if ($query === '') {
            return $url;
        }

        return $url . (str_contains($url, '?') ? '&' : '?') . $query;
    }
}
