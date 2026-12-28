<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security\Check;

use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\ClientAuth\ClientSecretBasic;
use Sritterkh\OAuth\ClientAuth\ClientSecretJwt;
use Sritterkh\OAuth\ClientAuth\ClientSecretPost;
use Sritterkh\OAuth\ClientAuth\PrivateKeyJwt;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Security\AssessmentSubject;
use Sritterkh\OAuth\Security\Finding;
use Sritterkh\OAuth\Security\SecurityCheck;
use Sritterkh\OAuth\Security\SecurityRanking;
use Sritterkh\OAuth\Security\SecurityRating;

/**
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class ClientAuthenticationCheck implements SecurityCheck
{
    public function assess(AssessmentSubject $subject): iterable
    {
        $authentication = $subject->configuration->authentication;
        $method = $subject->negotiated !== null
            ? $subject->negotiated->clientAuthenticationMethod
            : SecurityRanking::sortByStrength($authentication->methods(), SecurityRanking::clientAuthenticationMethod(...))[0] ?? ClientAuthenticationMethod::None;
        $rating = SecurityRating::fromScore(SecurityRanking::clientAuthenticationMethod($method));

        yield new Finding(
            'client_authentication.' . $method->value,
            $rating,
            'client.authentication',
            \sprintf('The client authenticates with "%s".', $method->value),
            match ($method) {
                ClientAuthenticationMethod::PrivateKeyJwt, ClientAuthenticationMethod::TlsClientAuth, ClientAuthenticationMethod::SelfSignedTlsClientAuth => null,
                ClientAuthenticationMethod::None => 'Server-side applications are confidential clients: register a key and use private_key_jwt.',
                default => 'Use private_key_jwt: no shared secret has to be stored or transmitted.',
            },
            'RFC 9700, section 2.5',
            [$method->value],
            'client_authentication',
            $method === ClientAuthenticationMethod::None ? 'client_authentication.none' : 'client_authentication.shared_secret',
        );

        // For client_secret_jwt, HMAC is inherent to the method and already reflected in its rating.
        if ($subject->negotiated !== null && $subject->negotiated->clientAssertionAlgorithm !== null && $method === ClientAuthenticationMethod::PrivateKeyJwt) {
            $algorithm = $subject->negotiated->clientAssertionAlgorithm;
            yield new Finding(
                'client_assertion_algorithm.' . $algorithm->value,
                SecurityRating::fromScore(SecurityRanking::signatureAlgorithm($algorithm)),
                'client.authentication.algorithm',
                \sprintf('Client assertions are signed with %s.', $algorithm->value),
                parameters: [$algorithm->value],
                messageKey: 'client_assertion_algorithm',
            );
        }

        yield from $this->credentialStrength($subject, $method);
    }

    /**
     * @return iterable<Finding>
     */
    private function credentialStrength(AssessmentSubject $subject, ClientAuthenticationMethod $method): iterable
    {
        if ($subject->keys === null) {
            return;
        }
        $authentication = $subject->configuration->authentication;

        try {
            $secret = match (true) {
                $authentication instanceof ClientSecretBasic, $authentication instanceof ClientSecretPost, $authentication instanceof ClientSecretJwt, $authentication instanceof AutomaticClientAuthentication => $authentication->secret(),
                default => null,
            };
            if ($secret instanceof SecretReference && \in_array($method, [ClientAuthenticationMethod::ClientSecretBasic, ClientAuthenticationMethod::ClientSecretPost, ClientAuthenticationMethod::ClientSecretJwt], true)) {
                $length = \strlen($subject->keys->secret($secret));
                if ($length < 32) {
                    yield new Finding('client_secret.short', SecurityRating::Weak, 'client.authentication.secret', \sprintf('The client secret has only %d bytes.', $length), 'Use a randomly generated secret of at least 32 bytes.', 'RFC 7518, section 3.2', [(string) $length]);
                }
            }

            $key = match (true) {
                $authentication instanceof PrivateKeyJwt, $authentication instanceof AutomaticClientAuthentication => $authentication->key(),
                default => null,
            };
            if ($key instanceof KeyReference && $method === ClientAuthenticationMethod::PrivateKeyJwt) {
                foreach ($subject->keys->keys($key) as $jwk) {
                    if ($jwk->isPrivate() && $jwk->type->value === 'RSA' && $jwk->size() < 3072) {
                        yield new Finding('client_key.rsa_2048', SecurityRating::Good, 'client.authentication.key', \sprintf('The client key is an RSA key with %d bits.', $jwk->size()), 'RSA keys of at least 3072 bits or elliptic curve keys are recommended beyond 2030.', 'NIST SP 800-57 Part 1', [(string) $jwk->size()]);
                    }
                }
            }
        } catch (ConfigurationException $e) {
            yield new Finding('client_credentials.unresolvable', SecurityRating::Insecure, 'client.authentication', 'The client credentials cannot be resolved: ' . $e->getMessage(), 'Check the key and secret references.', parameters: [$e->getMessage()]);
        }
    }
}
