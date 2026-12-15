<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Grant;

use Authwerk\OAuth\AuthorizationDetails\AuthorizationDetails;
use Authwerk\OAuth\Client\ClientContext;
use Authwerk\OAuth\ClientAuth\ClientAuthenticationMethod;
use Authwerk\OAuth\Exception\AuthwerkException;
use Authwerk\OAuth\Exception\ConfigurationException;
use Authwerk\OAuth\Token\TokenSet;
use InvalidArgumentException;

/**
 * Tokens for the client itself, without a user (RFC 6749, section 4.4) — e.g. for calling APIs from cron jobs.
 *
 * Only confidential clients may use this grant. {@see token()} reuses a cached token until shortly before it
 * expires; the cache is the environment's PSR-16 cache, so it must be private to the application.
 */
final class ClientCredentialsGrant
{
    /** Tokens are renewed this many seconds before they expire. */
    public const RENEWAL_MARGIN = 30;

    public function __construct(private readonly ClientContext $context) {}

    /**
     * Requests a new token.
     *
     * @param list<string>|null     $scopes     null: the configured scopes
     * @param array<string, string> $parameters further parameters, e.g. "resource"
     *
     * @throws ConfigurationException if the client has no credentials
     * @throws AuthwerkException      on any other failure
     */
    public function request(?array $scopes = null, ?AuthorizationDetails $authorizationDetails = null, array $parameters = []): TokenSet
    {
        if ($this->context->negotiated()->clientAuthenticationMethod === ClientAuthenticationMethod::None) {
            throw ConfigurationException::invalid('The client credentials grant requires client authentication (a confidential client).');
        }

        $scopes ??= $this->context->configuration->scopes;
        $parameters = ['grant_type' => 'client_credentials'] + $parameters;
        if ($scopes !== []) {
            $parameters['scope'] = implode(' ', $scopes);
        }
        if ($authorizationDetails !== null) {
            $authorizationDetails->assertSupportedBy($this->context->metadata());
            $parameters['authorization_details'] = $authorizationDetails->toJson();
        }

        return new TokenEndpoint($this->context)->request($parameters, null, $scopes);
    }

    /**
     * A valid token, from the cache if possible.
     *
     * @param list<string>|null     $scopes
     * @param array<string, string> $parameters
     *
     * @throws AuthwerkException
     */
    public function token(?array $scopes = null, ?AuthorizationDetails $authorizationDetails = null, array $parameters = []): TokenSet
    {
        $environment = $this->context->environment;
        $configuration = $this->context->configuration;
        $key = 'authwerk.client_credentials.' . hash('sha256', json_encode([
            $configuration->issuer, $configuration->clientId, $scopes ?? $configuration->scopes, $authorizationDetails?->details, $parameters,
        ], \JSON_THROW_ON_ERROR));

        $cached = $environment->cache->get($key);
        if (\is_array($cached)) {
            try {
                $tokens = TokenSet::fromArray($cached);
                if (!$tokens->isExpired($environment->clock->now(), self::RENEWAL_MARGIN)) {
                    return $tokens;
                }
            } catch (InvalidArgumentException) {
                // unreadable cache entry: request a new token
            }
        }

        $tokens = $this->request($scopes, $authorizationDetails, $parameters);
        if ($tokens->expiresAt !== null) {
            $ttl = $tokens->expiresAt->getTimestamp() - $environment->clock->now()->getTimestamp() - self::RENEWAL_MARGIN;
            if ($ttl > 0) {
                $environment->cache->set($key, $tokens->toArray(), $ttl);
            }
        }

        return $tokens;
    }
}
