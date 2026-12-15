<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Pipeline;

use Sritterkh\OAuth\Client\ClientContext;

/**
 * Turns the parameters of an authorization request into the URL the user agent is redirected to.
 * The default puts them into the query; PAR (RFC 9126) or JAR (RFC 9101) replace this. At most one may be active.
 */
interface AuthorizationRequestTransport
{
    /**
     * @param array<string, string> $parameters
     */
    public function createAuthorizationUrl(string $authorizationEndpoint, array $parameters, ClientContext $context): string;
}
