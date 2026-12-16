<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Jar;

use JsonException;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\KeySelector;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\ClientAuth\ClientSecretBasic;
use Sritterkh\OAuth\ClientAuth\ClientSecretJwt;
use Sritterkh\OAuth\ClientAuth\ClientSecretPost;
use Sritterkh\OAuth\ClientAuth\PrivateKeyJwt;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OAuth\Security\SecurityRanking;

/**
 * Creates request objects (RFC 9101, section 4) with the strongest algorithm that profiles, server and key allow.
 *
 * @internal used by {@see RequestObjectTransport}
 */
final class RequestObjectSigner
{
    /** Request objects are created right before the redirect; FAPI 2.0 allows at most 60 minutes. */
    public const LIFETIME = 300;
    public const TYPE = 'oauth-authz-req+jwt';

    public function __construct(
        private readonly Jar $jar,
        private readonly ClientContext $context,
    ) {}

    /**
     * @param array<string, string> $parameters the authorization request parameters
     *
     * @return array{string, int} the request object and its expiry timestamp
     *
     * @throws ProviderIncompatibleException|ConfigurationException
     */
    public function create(array $parameters): array
    {
        $now = $this->context->environment->clock->now()->getTimestamp();
        $claims = [
            ...self::typed($parameters),
            'iss' => $this->context->configuration->clientId,
            'aud' => $this->context->metadata()->issuer,
            'client_id' => $this->context->configuration->clientId,
            'jti' => Base64Url::encode(random_bytes(32)),
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + self::LIFETIME,
        ];

        try {
            $payload = json_encode($claims, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES);
            if ($this->jar->unsigned) {
                return [Base64Url::encode('{"alg":"none","typ":"' . self::TYPE . '"}') . '.' . Base64Url::encode($payload) . '.', $now + self::LIFETIME];
            }

            [$key, $algorithm] = $this->signingKey();

            return [$this->context->environment->jose->signer()->sign($payload, $key, $algorithm, ['typ' => self::TYPE]), $now + self::LIFETIME];
        } catch (JoseException|JsonException $e) {
            throw new ConfigurationException('The request object could not be signed: ' . $e->getMessage(), ErrorCode::ConfigurationInvalid, [], $e);
        }
    }

    /**
     * Parameters with JSON values are members of the request object, not strings (OpenID Connect Core 1.0, section
     * 6.1; RFC 9396, section 6); "max_age" is a number.
     *
     * @param array<string, string> $parameters
     *
     * @return array<string, mixed>
     */
    private static function typed(array $parameters): array
    {
        $typed = $parameters;
        foreach (['claims', 'authorization_details'] as $name) {
            if (isset($parameters[$name])) {
                $typed[$name] = json_decode($parameters[$name], flags: \JSON_THROW_ON_ERROR);
            }
        }
        if (isset($parameters['max_age']) && ctype_digit($parameters['max_age'])) {
            $typed['max_age'] = (int) $parameters['max_age'];
        }

        return $typed;
    }

    /**
     * Algorithms the credentials of the client can produce at all, strongest first (keys are not resolved).
     *
     * @return list<SignatureAlgorithm>
     */
    public static function candidates(Jar $jar, ClientConfiguration $configuration): array
    {
        $allowed = $jar->algorithm !== null ? [$jar->algorithm] : $configuration->policy->requestObjectSigningAlgorithms();
        $key = self::keyReference($jar, $configuration) !== null;
        $secret = self::secretReference($configuration) !== null;

        return SecurityRanking::sortByStrength(
            array_values(array_filter($allowed, static fn(SignatureAlgorithm $algorithm): bool => $algorithm->isSymmetric() ? $secret && !$key : $key)),
            SecurityRanking::signatureAlgorithm(...),
        );
    }

    public static function hasCredentials(Jar $jar, ClientConfiguration $configuration): bool
    {
        return self::keyReference($jar, $configuration) !== null || self::secretReference($configuration) !== null;
    }

    /**
     * @return array{Jwk, SignatureAlgorithm}
     *
     * @throws ProviderIncompatibleException
     */
    private function signingKey(): array
    {
        $configuration = $this->context->configuration;
        $environment = $this->context->environment;
        $supported = $this->context->metadata()->requestObjectSigningAlgValuesSupported();
        $keyReference = self::keyReference($this->jar, $configuration);
        $keys = $keyReference === null ? null : $environment->keys->keys($keyReference);
        $secret = self::secretReference($configuration);

        foreach (self::candidates($this->jar, $configuration) as $algorithm) {
            if ($supported !== null && !\in_array($algorithm->value, $supported, true)) {
                continue;
            }
            if ($algorithm->isSymmetric()) {
                $bytes = $secret === null ? '' : $environment->keys->secret($secret);
                if (\strlen($bytes) * 8 >= (int) $algorithm->minimumKeySize()) {
                    return [Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode($bytes)]), $algorithm];
                }

                continue;
            }
            $key = $keys === null ? null : (KeySelector::forSigning($keys, $algorithm)[0] ?? null);
            if ($key !== null) {
                return [$key, $algorithm];
            }
        }

        throw new ProviderIncompatibleException($this->context->metadata()->issuer, [
            new Violation(Jar::KEY, 'No request object algorithm is supported by the key, the active profiles and the server.'),
        ]);
    }

    private static function keyReference(Jar $jar, ClientConfiguration $configuration): ?KeyReference
    {
        $authentication = $configuration->authentication;

        return $jar->key ?? match (true) {
            $authentication instanceof PrivateKeyJwt, $authentication instanceof AutomaticClientAuthentication => $authentication->key(),
            default => null,
        };
    }

    private static function secretReference(ClientConfiguration $configuration): ?SecretReference
    {
        $authentication = $configuration->authentication;

        return match (true) {
            $authentication instanceof AutomaticClientAuthentication,
            $authentication instanceof ClientSecretBasic,
            $authentication instanceof ClientSecretPost,
            $authentication instanceof ClientSecretJwt => $authentication->secret(),
            default => null,
        };
    }
}
