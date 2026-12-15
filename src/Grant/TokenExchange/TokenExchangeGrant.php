<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Grant\TokenExchange;

use Authwerk\OAuth\Client\ClientContext;
use Authwerk\OAuth\Exception\AuthwerkException;
use Authwerk\OAuth\Exception\InvalidResponseException;
use Authwerk\OAuth\Grant\TokenEndpoint;

/**
 * OAuth 2.0 token exchange (RFC 8693): impersonation and delegation, e.g. a backend service exchanging a user's
 * access token for a token for a downstream API.
 */
final class TokenExchangeGrant
{
    public const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';

    public function __construct(private readonly ClientContext $context) {}

    /**
     * @throws AuthwerkException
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
