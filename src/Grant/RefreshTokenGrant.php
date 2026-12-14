<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Grant;

use Authwerk\OAuth\Client\ClientContext;
use Authwerk\OAuth\Exception\AuthwerkException;
use Authwerk\OAuth\Exception\InvalidGrantException;
use Authwerk\OAuth\Token\TokenSet;
use InvalidArgumentException;

/**
 * Refreshes access tokens (RFC 6749, section 6).
 */
final class RefreshTokenGrant
{
    public function __construct(private readonly ClientContext $context) {}

    /**
     * Refreshes a token set. If the server does not issue a new refresh token, the old one is kept (section 6).
     *
     * @param list<string>|null $scopes a subset of the originally granted scopes, or null to keep them
     *
     * @throws InvalidGrantException if the refresh token is invalid or revoked: the user must log in again
     * @throws AuthwerkException     on any other failure
     */
    public function refresh(TokenSet $tokens, ?array $scopes = null): TokenSet
    {
        $refreshToken = $tokens->refreshToken ?? throw new InvalidArgumentException('The token set has no refresh token.');

        return $tokens->withRefreshed($this->refreshToken($refreshToken, $scopes));
    }

    /**
     * Refreshes with a bare refresh token.
     *
     * @param list<string>|null $scopes
     *
     * @throws AuthwerkException
     */
    public function refreshToken(string $refreshToken, ?array $scopes = null): TokenSet
    {
        $parameters = ['grant_type' => 'refresh_token', 'refresh_token' => $refreshToken];
        if ($scopes !== null && $scopes !== []) {
            $parameters['scope'] = implode(' ', $scopes);
        }

        return (new TokenEndpoint($this->context))->request($parameters, null, $scopes);
    }
}
