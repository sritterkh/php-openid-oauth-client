<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Resource;

use InvalidArgumentException;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;
use Sritterkh\OAuth\Bearer\BearerTokenUsage;
use Sritterkh\OAuth\Bearer\WwwAuthenticate;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Dpop\DpopProofs;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Token\TokenSet;

/**
 * Calls protected resources with an access token: as bearer token (RFC 6750) or DPoP-bound with a proof
 * (RFC 9449, section 7), including the nonce handshake of resource servers (section 9).
 *
 * ```php
 * $response = $oauth->resources()->send($requestFactory->createRequest('GET', 'https://api.example.com/orders'), $tokens);
 * if ($response->getStatusCode() === 401 && BearerError::fromResponse($response)?->isInsufficientUserAuthentication()) { ... step-up ... }
 * ```
 */
final class ResourceClient
{
    public function __construct(private readonly ClientContext $context) {}

    /**
     * Adds the access token (and the DPoP proof) to a request.
     *
     * @throws InvalidArgumentException if the token type is not understood or the DPoP key is missing
     * @throws OAuthException
     */
    public function authorize(RequestInterface $request, TokenSet $tokens): RequestInterface
    {
        if (!$tokens->isDpop()) {
            return new BearerTokenUsage()->authorize($request, $tokens);
        }

        $key = $tokens->proofKey ?? throw new InvalidArgumentException('The DPoP-bound token set has no proof key.');
        if (preg_match('/^[A-Za-z0-9\-._~+\/]+=*$/D', $tokens->accessToken) !== 1) {
            throw new InvalidArgumentException('The access token contains characters not allowed in the Authorization header.');
        }

        return $request
            ->withHeader('Authorization', 'DPoP ' . $tokens->accessToken)
            ->withHeader(DpopProofs::HEADER, $this->proofs()->create($key, $request->getMethod(), (string) $request->getUri(), $tokens->accessToken));
    }

    /**
     * Sends the request with the access token. A resource server asking for a DPoP nonce gets the request once more.
     *
     * @throws InvalidArgumentException
     * @throws OAuthException on transport failures; HTTP error statuses are returned, not thrown
     */
    public function send(RequestInterface $request, TokenSet $tokens): ResponseInterface
    {
        $response = $this->context->transport->send($this->authorize($request, $tokens), 'resource server');
        if (!$tokens->isDpop()) {
            return $response;
        }

        $uri = (string) $request->getUri();
        $newNonce = $this->proofs()->rememberNonce($uri, $response);
        if ($response->getStatusCode() === 401 && $newNonce && self::asksForNonce($response)) {
            $response = $this->context->transport->send($this->authorize($request, $tokens), 'resource server');
            $this->proofs()->rememberNonce($uri, $response);
        }

        return $response;
    }

    private static function asksForNonce(ResponseInterface $response): bool
    {
        foreach (WwwAuthenticate::fromResponse($response) as $challenge) {
            if ($challenge->is('DPoP') && $challenge->parameter('error') === 'use_dpop_nonce') {
                return true;
            }
        }

        return false;
    }

    private function proofs(): DpopProofs
    {
        return new DpopProofs($this->context->environment);
    }
}
