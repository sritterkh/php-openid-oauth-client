<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Grant\AuthorizationCode;

use Authwerk\Jose\Serialization\Base64Url;
use Authwerk\OAuth\AuthorizationDetails\AuthorizationDetails;
use Authwerk\OAuth\Client\ClientContext;
use Authwerk\OAuth\Exception\AuthwerkException;
use Authwerk\OAuth\Exception\InvalidResponseException;
use Authwerk\OAuth\Exception\ProtocolErrorException;
use Authwerk\OAuth\Exception\ProviderIncompatibleException;
use Authwerk\OAuth\Exception\TransactionException;
use Authwerk\OAuth\Grant\TokenEndpoint;
use Authwerk\OAuth\Pipeline\AuthorizationRequestBuilder;
use Authwerk\OAuth\Profile\Violation;
use Psr\Http\Message\ServerRequestInterface;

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
     * @throws AuthwerkException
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
     * @throws AuthwerkException      on any other failure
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
     * @throws AuthwerkException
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

        return new AuthorizationCodeResult($tokens, $transaction);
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
