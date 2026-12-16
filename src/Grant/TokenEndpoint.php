<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant;

use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OAuth\Token\TokenSet;

/**
 * Sends token requests: applies pipeline contributors and client authentication, validates the response.
 * Used by all grants; extensions implementing further grants can use it as well.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class TokenEndpoint
{
    public function __construct(private readonly ClientContext $context) {}

    /**
     * @param array<string, string>       $parameters         the grant-specific parameters
     * @param list<string>|null           $requestedScopes    the granted scopes if the response does not list them
     * @param array<string, list<string>> $repeatedParameters parameters with several values, e.g. "resource"
     *
     * @throws OAuthException
     */
    public function request(array $parameters, ?AuthorizationTransaction $transaction = null, ?array $requestedScopes = null, array $repeatedParameters = []): TokenSet
    {
        $metadata = $this->context->metadata();
        $endpoint = $metadata->tokenEndpoint() ?? throw new ProviderIncompatibleException(
            $metadata->issuer,
            [new Violation('configuration', 'The server has no token endpoint.')],
        );

        $pipeline = $this->context->pipeline();
        $request = $pipeline->contributeToTokenRequest(new FormRequest($endpoint, $parameters, [], $repeatedParameters), $transaction);
        $request = $this->context->authenticate($request);

        $response = $this->context->transport->postForm($request, 'token endpoint');
        $pipeline->validateTokenResponse($response, $transaction);

        return TokenSet::fromResponse($response->data, $this->context->environment->clock->now(), $requestedScopes);
    }
}
