<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;

/**
 * The protocol options chosen for a client and its authorization server: the strongest combination that the
 * configuration, the security profiles, the available credentials and the server metadata allow.
 */
final class NegotiatedSecurity
{
    /**
     * @param list<SignatureAlgorithm> $tokenSigningAlgorithms algorithms accepted for server-issued JWTs, strongest first
     * @param array<string, mixed>     $extensions             decisions of extensions, keyed by extension
     */
    public function __construct(
        public readonly ClientAuthenticationMethod $clientAuthenticationMethod,
        public readonly ?SignatureAlgorithm $clientAssertionAlgorithm,
        public readonly ?string $pkceMethod,
        public readonly bool $issuerParameterRequired,
        public readonly array $tokenSigningAlgorithms,
        public readonly bool $pushedAuthorizationRequests = false,
        public readonly array $extensions = [],
    ) {}

    /**
     * @return array{client_authentication_method: string, client_assertion_algorithm: string|null, pkce_method: string|null, issuer_parameter_required: bool, token_signing_algorithms: list<string>, pushed_authorization_requests: bool, extensions: array<string, mixed>}
     */
    public function describe(): array
    {
        return [
            'client_authentication_method' => $this->clientAuthenticationMethod->value,
            'client_assertion_algorithm' => $this->clientAssertionAlgorithm?->value,
            'pkce_method' => $this->pkceMethod,
            'issuer_parameter_required' => $this->issuerParameterRequired,
            'token_signing_algorithms' => \array_map(static fn(SignatureAlgorithm $algorithm): string => $algorithm->value, $this->tokenSigningAlgorithms),
            'pushed_authorization_requests' => $this->pushedAuthorizationRequests,
            'extensions' => $this->extensions,
        ];
    }
}
