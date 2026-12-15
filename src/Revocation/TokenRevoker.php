<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Revocation;

use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OAuth\Token\TokenSet;
use Sritterkh\OAuth\Token\TokenTypeHint;

/**
 * Revokes tokens (RFC 7009), e.g. on logout.
 */
final class TokenRevoker
{
    public function __construct(private readonly ClientContext $context) {}

    /**
     * Revoking an unknown or already invalid token succeeds (section 2.2).
     *
     * @throws OAuthException
     */
    public function revoke(string $token, ?TokenTypeHint $hint = null): void
    {
        $metadata = $this->context->metadata();
        $endpoint = $metadata->revocationEndpoint() ?? throw new ProviderIncompatibleException(
            $metadata->issuer,
            [new Violation('configuration', 'The server has no revocation endpoint.')],
        );

        $request = new FormRequest($endpoint, ['token' => $token]);
        if ($hint !== null) {
            $request = $request->withParameter('token_type_hint', $hint->value);
        }
        $request = $this->context->authenticate($request);

        $httpRequest = $this->context->environment->requestFactory->createRequest('POST', $request->uri)
            ->withHeader('Content-Type', 'application/x-www-form-urlencoded')
            ->withBody($this->context->environment->streamFactory->createStream(http_build_query($request->parameters, '', '&', \PHP_QUERY_RFC1738)));
        foreach ($request->headers as $name => $value) {
            $httpRequest = $httpRequest->withHeader($name, $value);
        }

        $response = $this->context->transport->send($httpRequest, 'revocation endpoint');
        $this->context->transport->assertSuccessful($response, 'revocation endpoint');
    }

    /**
     * Revokes the refresh token if present (which usually invalidates the access tokens issued with it, section 2.1),
     * otherwise the access token.
     *
     * @throws OAuthException
     */
    public function revokeTokenSet(TokenSet $tokens): void
    {
        if ($tokens->refreshToken !== null) {
            $this->revoke($tokens->refreshToken, TokenTypeHint::RefreshToken);

            return;
        }

        $this->revoke($tokens->accessToken, TokenTypeHint::AccessToken);
    }
}
