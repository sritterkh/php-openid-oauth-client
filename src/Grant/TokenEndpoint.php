<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant;

use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Exception\ProtocolErrorException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Http\JsonResponse;
use Sritterkh\OAuth\Pipeline\ProofOfPossession;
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
     * @param TokenSet|null               $previous           the token set being refreshed (for its proof key)
     *
     * @throws OAuthException
     */
    public function request(array $parameters, ?AuthorizationTransaction $transaction = null, ?array $requestedScopes = null, array $repeatedParameters = [], ?TokenSet $previous = null): TokenSet
    {
        $metadata = $this->context->metadata();
        $endpoint = $metadata->tokenEndpoint() ?? throw new ProviderIncompatibleException(
            $metadata->issuer,
            [new Violation('configuration', 'The server has no token endpoint.')],
        );

        $pipeline = $this->context->pipeline();
        $proof = $pipeline->proofOfPossession();
        $key = $proof?->keyForTokenRequest($transaction, $previous);

        $response = $this->send(new FormRequest($endpoint, $parameters, [], $repeatedParameters), $transaction, $proof, $key, true);

        $pipeline->validateTokenResponse($response, $transaction);
        $tokens = TokenSet::fromResponse($response->data, $this->context->environment->clock->now(), $requestedScopes);

        return $proof !== null && $key !== null ? $proof->bindTokenSet($tokens, $key, $response) : $tokens;
    }

    /**
     * @throws OAuthException
     */
    private function send(FormRequest $form, ?AuthorizationTransaction $transaction, ?ProofOfPossession $proof, ?Jwk $key, bool $mayRetry): JsonResponse
    {
        $request = $this->context->pipeline()->contributeToTokenRequest($form, $transaction);
        $request = $this->context->authenticate($request);
        if ($proof !== null && $key !== null) {
            $request = $proof->proveTokenRequest($request, $key);
        }

        try {
            return $this->context->transport->postForm($request, 'token endpoint');
        } catch (ProtocolErrorException $e) {
            if ($mayRetry && $proof !== null && $proof->retryTokenRequest($e)) {
                return $this->send($form, $transaction, $proof, $key, false);
            }

            throw $e;
        }
    }
}
