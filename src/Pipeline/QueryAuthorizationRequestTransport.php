<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Pipeline;

use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Http\UrlPolicy;

/**
 * Sends the authorization request parameters in the query of the authorization endpoint URL (RFC 6749, section 4.1.1).
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class QueryAuthorizationRequestTransport implements AuthorizationRequestTransport
{
    public function createAuthorizationUrl(string $authorizationEndpoint, array $parameters, ClientContext $context): string
    {
        return UrlPolicy::withQuery($authorizationEndpoint, $parameters);
    }
}
