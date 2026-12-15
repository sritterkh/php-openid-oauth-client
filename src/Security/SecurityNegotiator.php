<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\KeySelector;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\ClientAuth\ClientSecretJwt;
use Sritterkh\OAuth\ClientAuth\PrivateKeyJwt;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Profile\Violation;

/**
 * Chooses the strongest protocol options that configuration, profiles, credentials and server all support.
 *
 * Strength comes from {@see SecurityRanking}; within the same strength the order of the policy is kept.
 */
final class SecurityNegotiator
{
    public function __construct(private readonly Environment $environment) {}

    /**
     * @throws ProviderIncompatibleException if no acceptable combination exists
     * @throws ConfigurationException        if referenced credentials cannot be resolved
     */
    public function negotiate(ClientConfiguration $configuration, AuthorizationServerMetadata $metadata): NegotiatedSecurity
    {
        $method = $this->clientAuthenticationMethod($configuration, $metadata) ?? throw new ProviderIncompatibleException($metadata->issuer, [
            new Violation('negotiation', 'No client authentication method is supported by the client credentials, the active profiles and the server.', Setting::ClientAuthenticationMethods->value),
        ]);

        $assertionAlgorithm = null;
        if ($method === ClientAuthenticationMethod::PrivateKeyJwt || $method === ClientAuthenticationMethod::ClientSecretJwt) {
            $assertionAlgorithm = $this->assertionAlgorithm($configuration, $metadata, $method) ?? throw new ProviderIncompatibleException($metadata->issuer, [
                new Violation('negotiation', \sprintf('No client assertion algorithm for "%s" is supported by the credentials, the active profiles and the server.', $method->value), Setting::ClientAssertionSigningAlgorithms->value),
            ]);
        }

        $policy = $configuration->policy;

        return new NegotiatedSecurity(
            $method,
            $assertionAlgorithm,
            $this->pkceMethod($configuration, $metadata),
            $policy->requireIssuerParameter() || $metadata->authorizationResponseIssParameterSupported(),
            SecurityRanking::sortByStrength($policy->tokenSigningAlgorithms(), SecurityRanking::signatureAlgorithm(...)),
            // PAR keeps the request parameters out of the browser: used whenever the server offers it, unless disabled.
            // A server that requires PAR gets it even then, as it would reject every other request.
            $metadata->pushedAuthorizationRequestEndpoint() !== null
                && ($policy->usePushedAuthorizationRequests() || $policy->requirePushedAuthorizationRequests() || $metadata->requirePushedAuthorizationRequests()),
        );
    }

    private function clientAuthenticationMethod(ClientConfiguration $configuration, AuthorizationServerMetadata $metadata): ?ClientAuthenticationMethod
    {
        $authentication = $configuration->authentication;
        $serverMethods = $metadata->tokenEndpointAuthMethodsSupported();

        $candidates = array_values(array_filter(
            $authentication->methods(),
            fn(ClientAuthenticationMethod $method): bool => $configuration->policy->allowsClientAuthenticationMethod($method)
                && ($method === ClientAuthenticationMethod::None || \in_array($method->value, $serverMethods, true))
                && (!$authentication instanceof AutomaticClientAuthentication || $this->usable($authentication, $method)),
        ));

        return SecurityRanking::sortByStrength($candidates, SecurityRanking::clientAuthenticationMethod(...))[0] ?? null;
    }

    private function assertionAlgorithm(ClientConfiguration $configuration, AuthorizationServerMetadata $metadata, ClientAuthenticationMethod $method): ?SignatureAlgorithm
    {
        $authentication = $configuration->authentication;
        $symmetric = $method === ClientAuthenticationMethod::ClientSecretJwt;
        $serverAlgorithms = $metadata->tokenEndpointAuthSigningAlgValuesSupported();

        $configured = match (true) {
            $authentication instanceof PrivateKeyJwt, $authentication instanceof ClientSecretJwt => $authentication->algorithm(),
            default => null,
        };

        $candidates = array_values(array_filter(
            $configured !== null ? [$configured] : $configuration->policy->clientAssertionSigningAlgorithms(),
            static fn(SignatureAlgorithm $algorithm): bool => $algorithm->isSymmetric() === $symmetric
                && ($serverAlgorithms === null || \in_array($algorithm->value, $serverAlgorithms, true)),
        ));

        if ($symmetric) {
            $secret = $this->secretReference($authentication);
            $length = $secret === null ? 0 : \strlen($this->environment->keys->secret($secret)) * 8;
            $candidates = array_values(array_filter($candidates, static fn(SignatureAlgorithm $algorithm): bool => $length >= (int) $algorithm->minimumKeySize()));
        } else {
            $reference = $this->keyReference($authentication);
            $keys = $reference === null ? null : $this->environment->keys->keys($reference);
            $candidates = array_values(array_filter($candidates, static fn(SignatureAlgorithm $algorithm): bool => $keys !== null && KeySelector::forSigning($keys, $algorithm) !== []));
        }

        return SecurityRanking::sortByStrength($candidates, SecurityRanking::signatureAlgorithm(...))[0] ?? null;
    }

    private function pkceMethod(ClientConfiguration $configuration, AuthorizationServerMetadata $metadata): ?string
    {
        $policy = $configuration->policy;
        $supported = $metadata->codeChallengeMethodsSupported();
        $candidates = SecurityRanking::sortByStrength(
            array_values(array_filter($policy->pkceMethods(), static fn(string $method): bool => $supported === null || \in_array($method, $supported, true))),
            SecurityRanking::pkceMethod(...),
        );

        // Required PKCE that the server does not support was already rejected by the compatibility check.
        return $candidates[0] ?? ($policy->requirePkce() ? ($policy->pkceMethods()[0] ?? null) : null);
    }

    private function usable(AutomaticClientAuthentication $authentication, ClientAuthenticationMethod $method): bool
    {
        if ($method !== ClientAuthenticationMethod::ClientSecretJwt) {
            return true;
        }

        // client_secret_jwt needs a secret of at least 256 bits for HS256 (RFC 7518, section 3.2).
        $secret = $authentication->secret();

        return $secret !== null && \strlen($this->environment->keys->secret($secret)) >= 32;
    }

    private function secretReference(object $authentication): ?SecretReference
    {
        return $authentication instanceof ClientSecretJwt || $authentication instanceof AutomaticClientAuthentication ? $authentication->secret() : null;
    }

    private function keyReference(object $authentication): ?KeyReference
    {
        return $authentication instanceof PrivateKeyJwt || $authentication instanceof AutomaticClientAuthentication ? $authentication->key() : null;
    }
}
