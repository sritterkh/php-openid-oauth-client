<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;

/**
 * Security-relevant settings that profiles constrain and configurations set.
 */
enum Setting: string
{
    /** Algorithms accepted for JWTs issued by the authorization server (ID tokens, signed responses, ...). */
    case TokenSigningAlgorithms = 'token_signing_algorithms';

    /** Algorithms the client may use for client assertions (client_secret_jwt, private_key_jwt). */
    case ClientAssertionSigningAlgorithms = 'client_assertion_signing_algorithms';

    /** Algorithms the client may use to sign request objects (JAR, RFC 9101). */
    case RequestObjectSigningAlgorithms = 'request_object_signing_algorithms';

    /** Algorithms the client may use for DPoP proofs (RFC 9449). */
    case DpopSigningAlgorithms = 'dpop_signing_algorithms';

    /** Token endpoint authentication methods the client may use. */
    case ClientAuthenticationMethods = 'client_authentication_methods';

    /** PKCE code challenge methods (RFC 7636). */
    case PkceMethods = 'pkce_methods';

    /** Whether PKCE must be used for every authorization request. */
    case RequirePkce = 'require_pkce';

    /** Whether endpoints and redirect URIs must use TLS (loopback addresses excepted). */
    case RequireHttps = 'require_https';

    /** Whether authorization responses must contain "iss" (RFC 9207), even if the server does not advertise it. */
    case RequireIssuerParameter = 'require_issuer_parameter';

    /** Whether pushed authorization requests (RFC 9126) are used when the server supports them. */
    case PushedAuthorizationRequests = 'pushed_authorization_requests';

    /** Whether pushed authorization requests must be used; servers without PAR are incompatible. */
    case RequirePushedAuthorizationRequests = 'require_pushed_authorization_requests';

    /** Tolerated clock difference in seconds when validating time-based claims. */
    case MaxClockSkew = 'max_clock_skew';

    /** Maximum lifetime of a pending authorization transaction in seconds. */
    case TransactionLifetime = 'transaction_lifetime';

    public function kind(): SettingKind
    {
        return match ($this) {
            self::TokenSigningAlgorithms, self::ClientAssertionSigningAlgorithms, self::RequestObjectSigningAlgorithms, self::DpopSigningAlgorithms, self::ClientAuthenticationMethods, self::PkceMethods => SettingKind::List,
            self::RequirePkce, self::RequireHttps, self::RequireIssuerParameter, self::PushedAuthorizationRequests, self::RequirePushedAuthorizationRequests => SettingKind::Flag,
            self::MaxClockSkew, self::TransactionLifetime => SettingKind::Integer,
        };
    }

    /**
     * All values a list setting can take, in order of preference.
     *
     * @return list<string>
     */
    public function universe(): array
    {
        return match ($this) {
            self::TokenSigningAlgorithms, self::ClientAssertionSigningAlgorithms, self::RequestObjectSigningAlgorithms => \array_map(
                static fn(SignatureAlgorithm $algorithm): string => $algorithm->value,
                [
                    SignatureAlgorithm::PS256, SignatureAlgorithm::ES256, SignatureAlgorithm::EdDSA, SignatureAlgorithm::Ed25519,
                    SignatureAlgorithm::RS256, SignatureAlgorithm::PS384, SignatureAlgorithm::PS512, SignatureAlgorithm::ES384,
                    SignatureAlgorithm::ES512, SignatureAlgorithm::RS384, SignatureAlgorithm::RS512, SignatureAlgorithm::HS256,
                    SignatureAlgorithm::HS384, SignatureAlgorithm::HS512,
                ],
            ),
            // Asymmetric only (RFC 9449, section 4.2); compact and fast algorithms first.
            self::DpopSigningAlgorithms => \array_map(
                static fn(SignatureAlgorithm $algorithm): string => $algorithm->value,
                [
                    SignatureAlgorithm::ES256, SignatureAlgorithm::EdDSA, SignatureAlgorithm::Ed25519, SignatureAlgorithm::ES384,
                    SignatureAlgorithm::ES512, SignatureAlgorithm::PS256, SignatureAlgorithm::PS384, SignatureAlgorithm::PS512,
                    SignatureAlgorithm::RS256, SignatureAlgorithm::RS384, SignatureAlgorithm::RS512,
                ],
            ),
            self::ClientAuthenticationMethods => \array_map(
                static fn(ClientAuthenticationMethod $method): string => $method->value,
                ClientAuthenticationMethod::cases(),
            ),
            self::PkceMethods => ['S256', 'plain'],
            default => [],
        };
    }

    /**
     * The value if neither profiles nor configuration set one.
     *
     * @return list<string>|bool|int
     */
    public function defaultValue(): array|bool|int
    {
        return match ($this->kind()) {
            SettingKind::List => $this->universe(),
            SettingKind::Flag => $this === self::PushedAuthorizationRequests,
            SettingKind::Integer => match ($this) {
                self::MaxClockSkew => 60,
                default => 600,
            },
        };
    }
}
