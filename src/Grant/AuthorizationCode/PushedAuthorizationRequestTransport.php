<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\AuthorizationCode;

use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Http\UrlPolicy;
use Sritterkh\OAuth\Pipeline\AuthorizationRequestTransport;

/**
 * Pushed authorization requests (RFC 9126): the authorization request parameters are sent directly to the server,
 * authenticated like a token request, and the user agent only carries the returned "request_uri".
 *
 * This keeps parameters out of browser history, logs and referrers, prevents their manipulation in the browser and
 * lets the server authenticate the client before the user interacts.
 *
 * @internal built-in pipeline contributor, active when PAR was negotiated
 */
final class PushedAuthorizationRequestTransport implements AuthorizationRequestTransport
{
    /**
     * @throws OAuthException
     */
    public function createAuthorizationUrl(string $authorizationEndpoint, array $parameters, ClientContext $context): string
    {
        $endpoint = $context->metadata()->pushedAuthorizationRequestEndpoint()
            ?? throw InvalidResponseException::create('The server metadata lost its PAR endpoint.'); // @codeCoverageIgnore

        $request = $context->authenticate(new FormRequest($endpoint, $parameters));
        $response = $context->transport->postForm($request, 'pushed authorization request endpoint');

        $requestUri = $response->string('request_uri');
        $expiresIn = $response->data['expires_in'] ?? null;
        if ($requestUri === null || $requestUri === '') {
            throw InvalidResponseException::create('The PAR response contains no "request_uri" (RFC 9126, section 2.2).');
        }
        if (!\is_int($expiresIn) || $expiresIn <= 0) {
            throw InvalidResponseException::create('The PAR response contains no positive "expires_in" (RFC 9126, section 2.2).');
        }

        // Only client_id and request_uri are sent through the browser (RFC 9126, section 4).
        return UrlPolicy::withQuery($authorizationEndpoint, ['client_id' => $context->configuration->clientId, 'request_uri' => $requestUri]);
    }
}
