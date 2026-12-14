<?php

declare(strict_types=1);

namespace Authwerk\OAuth\ClientAuth;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\Exception\JoseException;
use Authwerk\Jose\Jwk\Jwk;
use Authwerk\Jose\Serialization\Base64Url;
use Authwerk\OAuth\Exception\ConfigurationException;
use Authwerk\OAuth\Exception\ErrorCode;
use Authwerk\OAuth\Http\FormRequest;
use Authwerk\OAuth\Profile\EffectivePolicy;
use JsonException;

/**
 * Creates JWT client assertions (RFC 7523, sections 2.2 and 3).
 *
 * The audience is the issuer identifier of the authorization server, as recommended by current guidance
 * (draft-ietf-oauth-rfc7523bis, FAPI 2.0) to prevent assertions from being accepted by other servers.
 *
 * @internal
 */
final class ClientAssertion
{
    public const TYPE = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
    public const LIFETIME = 60;

    private function __construct() {}

    public static function addTo(FormRequest $request, ClientAuthenticationContext $context, Jwk $key, SignatureAlgorithm $algorithm): FormRequest
    {
        $now = $context->environment->clock->now()->getTimestamp();
        $claims = [
            'iss' => $context->clientId,
            'sub' => $context->clientId,
            'aud' => $context->metadata->issuer,
            'jti' => Base64Url::encode(random_bytes(32)),
            'iat' => $now,
            'exp' => $now + self::LIFETIME,
        ];

        try {
            $assertion = $context->environment->jose->signer()->sign(
                json_encode($claims, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES),
                $key,
                $algorithm,
                ['typ' => 'JWT'] + self::certificateHeaders($key),
            );
        } catch (JoseException|JsonException $e) {
            throw new ConfigurationException(
                \sprintf('The client assertion could not be signed with "%s": %s', $algorithm->value, $e->getMessage()),
                ErrorCode::ConfigurationInvalid,
                ['algorithm' => $algorithm->value],
                $e,
            );
        }

        return $request->withParameters([
            'client_id' => $context->clientId,
            'client_assertion_type' => self::TYPE,
            'client_assertion' => $assertion,
        ]);
    }

    /**
     * Certificate thumbprints of the key, required by some servers (e.g. Microsoft Entra ID) to identify the key.
     *
     * @return array<string, string>
     */
    private static function certificateHeaders(Jwk $key): array
    {
        $headers = [];
        foreach (['x5t#S256', 'x5t'] as $member) {
            $value = $key->toArray()[$member] ?? null;
            if (\is_string($value)) {
                $headers[$member] = $value;
            }
        }

        return $headers;
    }

    /**
     * @return list<string>
     */
    public static function validateAlgorithm(?SignatureAlgorithm $algorithm, EffectivePolicy $policy): array
    {
        if ($algorithm === null || \in_array($algorithm, $policy->clientAssertionSigningAlgorithms(), true)) {
            return [];
        }

        return [\sprintf('The client assertion algorithm "%s" is not allowed by the active profiles.', $algorithm->value)];
    }
}
