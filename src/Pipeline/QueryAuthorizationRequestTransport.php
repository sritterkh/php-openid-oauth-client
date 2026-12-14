<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Pipeline;

use Authwerk\OAuth\Client\ClientContext;
use Authwerk\OAuth\Http\UrlPolicy;

/**
 * Sends the authorization request parameters in the query of the authorization endpoint URL (RFC 6749, section 4.1.1).
 */
final class QueryAuthorizationRequestTransport implements AuthorizationRequestTransport
{
    public function createAuthorizationUrl(string $authorizationEndpoint, array $parameters, ClientContext $context): string
    {
        return UrlPolicy::withQuery($authorizationEndpoint, $parameters);
    }
}
