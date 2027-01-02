<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\ClientAuth;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\KeySelector;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Profile\EffectivePolicy;

/**
 * JWT client assertion signed with the client's private key (RFC 7523, OpenID Connect Core 1.0, section 9).
 *
 * The recommended method: no shared secret exists, and the public key can be registered or published via "jwks_uri".
 * If no algorithm is configured, the first algorithm that the profiles allow, the server supports and a key of the
 * referenced set can produce is used.
 */
final class PrivateKeyJwt implements ClientAuthentication
{
    public function __construct(
        private readonly KeyReference $key,
        private readonly ?SignatureAlgorithm $algorithm = null,
    ) {}

    public function methods(): array
    {
        return [ClientAuthenticationMethod::PrivateKeyJwt];
    }

    public function key(): KeyReference
    {
        return $this->key;
    }

    /**
     * The configured algorithm, or null to use the negotiated one.
     */
    public function algorithm(): ?SignatureAlgorithm
    {
        return $this->algorithm;
    }

    public function validate(EffectivePolicy $policy): array
    {
        if ($this->algorithm?->isSymmetric() === true) {
            return [\sprintf('private_key_jwt requires an asymmetric algorithm, "%s" given.', $this->algorithm->value)];
        }

        return ClientAssertion::validateAlgorithm($this->algorithm, $policy);
    }

    public function authenticate(FormRequest $request, ClientAuthenticationContext $context): FormRequest
    {
        $keys = $context->environment->keys->keys($this->key);
        $serverAlgorithms = $context->metadata->tokenEndpointAuthSigningAlgValuesSupported();

        $preferred = $this->algorithm ?? $context->assertionAlgorithm;
        $candidates = $preferred !== null ? [$preferred] : array_values(array_filter(
            $context->policy->clientAssertionSigningAlgorithms(),
            static fn(SignatureAlgorithm $algorithm): bool => !$algorithm->isSymmetric()
                && ($serverAlgorithms === null || \in_array($algorithm->value, $serverAlgorithms, true)),
        ));

        foreach ($candidates as $algorithm) {
            $signingKeys = KeySelector::forSigning($keys, $algorithm);
            if ($signingKeys !== []) {
                return ClientAssertion::addTo($request, $context, $signingKeys[0], $algorithm);
            }
        }

        throw ConfigurationException::invalid(\sprintf(
            'The key "%s" contains no private key for any usable algorithm (%s).',
            $this->key->describe(),
            $candidates === [] ? 'none supported by both client and server' : implode(', ', \array_map(static fn(SignatureAlgorithm $a): string => $a->value, $candidates)),
        ));
    }
}
