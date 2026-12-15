<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\TokenExchange;

use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Grant\TokenEndpoint;

/**
 * OAuth 2.0 token exchange (RFC 8693): impersonation and delegation, e.g. a backend service exchanging a user's
 * access token for a token for a downstream API.
 */
final class TokenExchangeGrant
{
    public const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';

    public function __construct(private readonly ClientContext $context) {}

    /**
     * @throws OAuthException
     */
    public function exchange(TokenExchangeRequest $request): TokenExchangeResult
    {
        $request->authorizationDetails?->assertSupportedBy($this->context->metadata());
        $tokens = new TokenEndpoint($this->context)->request($request->parameters(), null, $request->scopes === [] ? null : $request->scopes, $request->repeatedParameters());

        $issuedTokenType = $tokens->parameter('issued_token_type');
        if (!\is_string($issuedTokenType) || $issuedTokenType === '') {
            throw InvalidResponseException::create('The token exchange response contains no "issued_token_type".');
        }

        return new TokenExchangeResult($tokens, $issuedTokenType);
    }
}
