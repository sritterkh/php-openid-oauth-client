<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Jar;

use DateTimeImmutable;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Grant\AuthorizationCode\PushedAuthorizationRequestTransport;
use Sritterkh\OAuth\Http\UrlPolicy;
use Sritterkh\OAuth\Pipeline\AuthorizationRequestTransport;

/**
 * Sends the authorization request as a request object: pushed (PAR), by reference or by value.
 *
 * @internal contributed by {@see Jar}
 */
final class RequestObjectTransport implements AuthorizationRequestTransport
{
    /**
     * Parameters repeated outside the request object for OpenID Connect providers, which require them in the
     * request syntax as well (OpenID Connect Core 1.0, section 6.1; RFC 9101, section 5). The server uses the values
     * of the request object.
     */
    private const DUPLICATED = ['response_type', 'scope'];

    public function __construct(
        private readonly Jar $jar,
        private readonly RequestObjectSigner $signer,
    ) {}

    public function createAuthorizationUrl(string $authorizationEndpoint, array $parameters, ClientContext $context): string
    {
        [$requestObject, $expiresAt] = $this->signer->create($parameters);
        $clientId = $context->configuration->clientId;

        if ($context->negotiated()->pushedAuthorizationRequests) {
            // RFC 9126, section 3: the request object is the only authorization request parameter of the push.
            return new PushedAuthorizationRequestTransport()->createAuthorizationUrl($authorizationEndpoint, ['client_id' => $clientId, 'request' => $requestObject], $context);
        }

        $query = ['client_id' => $clientId];
        if ($this->jar->publisher !== null) {
            $uri = $this->jar->publisher->publish($requestObject, new DateTimeImmutable('@' . $expiresAt));
            if (!UrlPolicy::isSecure($uri, true)) {
                throw InvalidResponseException::create(\sprintf('The request object publisher returned "%s"; an absolute https URL is required (RFC 9101, section 5.2).', $uri));
            }
            $query['request_uri'] = $uri;
        } else {
            $query['request'] = $requestObject;
        }
        foreach (self::DUPLICATED as $name) {
            if (isset($parameters[$name])) {
                $query[$name] = $parameters[$name];
            }
        }

        return UrlPolicy::withQuery($authorizationEndpoint, $query);
    }
}
