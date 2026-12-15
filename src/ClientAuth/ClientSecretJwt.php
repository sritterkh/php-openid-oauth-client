<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\ClientAuth;

use InvalidArgumentException;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Profile\EffectivePolicy;

/**
 * JWT client assertion signed with the client secret (OpenID Connect Core 1.0, section 9; RFC 7523).
 *
 * The secret must be at least as long as the HMAC output (32 bytes for HS256, RFC 7518 section 3.2). Without a
 * configured algorithm, the negotiated one is used (the strongest the secret length and the server allow).
 */
final class ClientSecretJwt implements ClientAuthentication
{
    public function __construct(
        private readonly SecretReference $secret,
        private readonly ?SignatureAlgorithm $algorithm = null,
    ) {
        if ($algorithm !== null && !$algorithm->isSymmetric()) {
            throw new InvalidArgumentException('client_secret_jwt requires an HMAC algorithm (HS256, HS384 or HS512).');
        }
    }

    public function methods(): array
    {
        return [ClientAuthenticationMethod::ClientSecretJwt];
    }

    public function secret(): SecretReference
    {
        return $this->secret;
    }

    /**
     * The configured algorithm, or null to use the strongest one the secret length and the server allow.
     */
    public function algorithm(): ?SignatureAlgorithm
    {
        return $this->algorithm;
    }

    public function validate(EffectivePolicy $policy): array
    {
        return ClientAssertion::validateAlgorithm($this->algorithm, $policy);
    }

    public function authenticate(FormRequest $request, ClientAuthenticationContext $context): FormRequest
    {
        $key = Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode($context->environment->keys->secret($this->secret))]);

        return ClientAssertion::addTo($request, $context, $key, $this->algorithm ?? $context->assertionAlgorithm ?? SignatureAlgorithm::HS256);
    }
}
