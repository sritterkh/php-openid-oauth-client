<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\AuthorizationCode;

use Psr\Http\Message\ServerRequestInterface;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Exception\ProtocolErrorException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Exception\TransactionException;
use Sritterkh\OAuth\Grant\TokenEndpoint;
use Sritterkh\OAuth\Pipeline\AuthorizationRequestBuilder;
use Sritterkh\OAuth\Profile\Violation;

/**
 * The authorization code grant (RFC 6749, section 4.1) with PKCE and issuer identification.
 *
 * 1. {@see start()} returns the URL to redirect to and a transaction the framework stores.
 * 2. The framework's callback endpoint passes the request to {@see complete()}, which validates the response and
 *    redeems the code.
 */
final class AuthorizationCodeFlow
{
    public function __construct(private readonly ClientContext $context) {}

    /**
     * @throws OAuthException
     */
    public function start(AuthorizationRequest $request = new AuthorizationRequest()): AuthorizationRedirect
    {
        $configuration = $this->context->configuration;
        $metadata = $this->context->metadata();
        $endpoint = $metadata->authorizationEndpoint() ?? throw new ProviderIncompatibleException(
            $metadata->issuer,
            [new Violation('configuration', 'The server has no authorization endpoint.')],
        );

        $redirectUri = $configuration->redirectUri($request->redirectUri);
        $scopes = $request->scopes ?? $configuration->scopes;
        $state = Base64Url::encode(random_bytes(32));

        $parameters = [
            'response_type' => 'code',
            'client_id' => $configuration->clientId,
            'redirect_uri' => $redirectUri,
            'state' => $state,
        ];
        if ($scopes !== []) {
            $parameters['scope'] = implode(' ', $scopes);
        }

        if (isset($request->parameters['authorization_details'])) {
            AuthorizationDetails::fromResponse($request->parameters['authorization_details'])?->assertSupportedBy($metadata);
        }

        $builder = new AuthorizationRequestBuilder($this->context, [...$parameters, ...$request->parameters]);
        $pipeline = $this->context->pipeline();
        $pipeline->contributeToAuthorizationRequest($builder);

        $now = $this->context->environment->clock->now();
        $transaction = new AuthorizationTransaction(
            $state,
            $metadata->issuer,
            $configuration->name,
            $redirectUri,
            $scopes,
            $now,
            $now->modify(\sprintf('+%d seconds', $configuration->policy->transactionLifetime())),
            $builder->transactionData(),
        );

        $url = $pipeline->authorizationRequestTransport()->createAuthorizationUrl($endpoint, $builder->parameters(), $this->context);

        return new AuthorizationRedirect($url, $transaction);
    }

    /**
     * Handles the callback: looks up the transaction by "state" and redeems the authorization code.
     *
     * @throws TransactionException   if no pending transaction matches (or it expired)
     * @throws ProtocolErrorException if the server returned an error (e.g. the user denied access)
     * @throws OAuthException      on any other failure
     */
    public function complete(ServerRequestInterface $request, TransactionStore $store): AuthorizationCodeResult
    {
        $parameters = self::responseParameters($request);
        $state = $parameters['state'] ?? throw TransactionException::notFound();
        $transaction = $store->take($state) ?? throw TransactionException::notFound();

        return $this->completeWithTransaction($parameters, $transaction);
    }

    /**
     * Handles the callback with a transaction the framework looked up itself.
     *
     * @param ServerRequestInterface|array<string, string> $response the callback request or its parameters
     *
     * @throws OAuthException
     */
    public function completeWithTransaction(ServerRequestInterface|array $response, AuthorizationTransaction $transaction): AuthorizationCodeResult
    {
        $parameters = \is_array($response) ? $response : self::responseParameters($response);

        if (!hash_equals($transaction->state, $parameters['state'] ?? '')) {
            throw TransactionException::notFound();
        }
        if ($transaction->clientName !== $this->context->configuration->name) {
            throw TransactionException::notFound();
        }
        if ($transaction->isExpired($this->context->environment->clock->now())) {
            throw TransactionException::expired();
        }

        $this->context->pipeline()->validateAuthorizationResponse($parameters, $transaction);

        if (isset($parameters['error'])) {
            throw ProtocolErrorException::fromErrorResponse($parameters, 'authorization endpoint');
        }

        $code = $parameters['code'] ?? '';
        if ($code === '') {
            throw InvalidResponseException::create('The authorization response contains neither a code nor an error.');
        }

        $tokens = new TokenEndpoint($this->context)->request([
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $transaction->redirectUri,
        ], $transaction, $transaction->scopes);

        return new AuthorizationCodeResult($tokens, $transaction, array_diff_key($parameters, ['code' => true]));
    }

    /**
     * Reads the response parameters from the query (default response mode) or a form POST ("form_post").
     *
     * @return array<string, string>
     */
    private static function responseParameters(ServerRequestInterface $request): array
    {
        $parameters = strtoupper($request->getMethod()) === 'POST' ? $request->getParsedBody() : $request->getQueryParams();
        if (!\is_array($parameters)) {
            parse_str((string) $request->getBody(), $parameters);
        }

        return array_filter($parameters, static fn(mixed $value, int|string $key): bool => \is_string($key) && \is_string($value), \ARRAY_FILTER_USE_BOTH);
    }
}
