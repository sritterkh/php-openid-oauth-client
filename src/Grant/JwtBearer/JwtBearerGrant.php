<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\JwtBearer;

use JsonException;
use SensitiveParameter;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Jwk\KeySelector;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Grant\TokenEndpoint;
use Sritterkh\OAuth\Token\TokenSet;

/**
 * JWT bearer authorization grant (RFC 7523, section 2.1; RFC 7521): a signed JWT asserting a subject is exchanged for
 * tokens — e.g. service accounts, or trust between systems without user interaction.
 */
final class JwtBearerGrant
{
    public const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

    /** Maximum lifetime of assertions created by {@see createAssertion()}. */
    public const MAX_LIFETIME = 300;

    public function __construct(private readonly ClientContext $context) {}

    /**
     * Exchanges an assertion for tokens.
     *
     * @param list<string>|null $scopes null: the configured scopes
     *
     * @throws OAuthException
     */
    public function request(#[SensitiveParameter] string $assertion, ?array $scopes = null, ?AuthorizationDetails $authorizationDetails = null): TokenSet
    {
        $scopes ??= $this->context->configuration->scopes;
        $parameters = ['grant_type' => self::GRANT_TYPE, 'assertion' => $assertion];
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
     * Creates and signs an assertion (RFC 7523, section 3) with the audience set to the server's issuer.
     *
     * @param string               $issuer  "iss": who issues the assertion, often the client ID
     * @param string               $subject "sub": the principal the token is requested for
     * @param array<string, mixed> $claims  further claims; the registered ones above cannot be overridden
     *
     * @throws ConfigurationException if the key or algorithm cannot be used
     * @throws OAuthException
     */
    public function createAssertion(KeyReference $key, SignatureAlgorithm $algorithm, string $issuer, string $subject, array $claims = [], int $lifetime = 60): string
    {
        if ($lifetime < 1 || $lifetime > self::MAX_LIFETIME) {
            throw ConfigurationException::invalid(\sprintf('The assertion lifetime must be between 1 and %d seconds.', self::MAX_LIFETIME));
        }
        if (!\in_array($algorithm, $this->context->configuration->policy->clientAssertionSigningAlgorithms(), true)) {
            throw ConfigurationException::invalid(\sprintf('The algorithm "%s" is not allowed by the active profiles.', $algorithm->value));
        }

        $environment = $this->context->environment;
        $now = $environment->clock->now()->getTimestamp();
        $payload = [
            'iss' => $issuer,
            'sub' => $subject,
            'aud' => $this->context->metadata()->issuer,
            'jti' => Base64Url::encode(random_bytes(32)),
            'iat' => $now,
            'exp' => $now + $lifetime,
        ] + $claims;

        try {
            $jwk = KeySelector::forSigning($environment->keys->keys($key), $algorithm)[0]
                ?? throw ConfigurationException::invalid(\sprintf('The key has no private key for "%s".', $algorithm->value));

            return $environment->jose->signer()->sign(json_encode($payload, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES), $jwk, $algorithm, ['typ' => 'JWT']);
        } catch (JoseException|JsonException $e) {
            throw new ConfigurationException(\sprintf('The assertion could not be signed: %s', $e->getMessage()), ErrorCode::ConfigurationInvalid, ['algorithm' => $algorithm->value], $e);
        }
    }
}
