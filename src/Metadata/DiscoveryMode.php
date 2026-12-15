<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Metadata;

/**
 * Which well-known location(s) to use for metadata discovery.
 */
enum DiscoveryMode: string
{
    /** RFC 8414: /.well-known/oauth-authorization-server inserted between host and path. */
    case OAuth = 'oauth';

    /** OpenID Connect Discovery 1.0: /.well-known/openid-configuration appended to the issuer. */
    case OpenIdConnect = 'openid';

    /** RFC 8414 first, OpenID Connect Discovery if the server answers 404 (RFC 8414, section 5). */
    case Auto = 'auto';

    /**
     * The metadata URLs to try, in order.
     *
     * @return non-empty-list<string>
     */
    public function urls(string $issuer): array
    {
        $parts = parse_url($issuer);
        $origin = ($parts['scheme'] ?? 'https') . '://' . ($parts['host'] ?? '') . (isset($parts['port']) ? ':' . $parts['port'] : '');
        $path = rtrim($parts['path'] ?? '', '/');

        $oauth = $origin . '/.well-known/oauth-authorization-server' . $path;
        $openId = rtrim($issuer, '/') . '/.well-known/openid-configuration';

        return match ($this) {
            self::OAuth => [$oauth],
            self::OpenIdConnect => [$openId],
            self::Auto => [$oauth, $openId],
        };
    }
}
