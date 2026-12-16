<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant;

use InvalidArgumentException;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\InvalidGrantException;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Token\TokenSet;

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
     * @throws OAuthException     on any other failure
     */
    public function refresh(TokenSet $tokens, ?array $scopes = null): TokenSet
    {
        $refreshToken = $tokens->refreshToken ?? throw new InvalidArgumentException('The token set has no refresh token.');

        return $tokens->withRefreshed($this->request($refreshToken, $scopes, $tokens));
    }

    /**
     * Refreshes with a bare refresh token.
     *
     * @param list<string>|null $scopes
     *
     * @throws OAuthException
     */
    public function refreshToken(string $refreshToken, ?array $scopes = null): TokenSet
    {
        return $this->request($refreshToken, $scopes, null);
    }

    /**
     * @param list<string>|null $scopes
     *
     * @throws OAuthException
     */
    private function request(string $refreshToken, ?array $scopes, ?TokenSet $previous): TokenSet
    {
        $parameters = ['grant_type' => 'refresh_token', 'refresh_token' => $refreshToken];
        if ($scopes !== null && $scopes !== []) {
            $parameters['scope'] = implode(' ', $scopes);
        }

        return new TokenEndpoint($this->context)->request($parameters, null, $scopes, [], $previous);
    }
}
