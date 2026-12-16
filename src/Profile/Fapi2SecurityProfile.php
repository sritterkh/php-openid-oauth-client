<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\Profile\Constraint\ServerMustAdvertisePkce;
use Sritterkh\OAuth\Profile\Constraint\TokensMustBeSenderConstrained;

/**
 * FAPI 2.0 Security Profile (final, section 5.3.3 for clients): pushed authorization requests, PKCE with S256,
 * issuer identification, asymmetric client authentication, sender-constrained tokens (DPoP or mutual TLS) and only
 * PS256, ES256 and EdDSA for signatures.
 *
 * ```php
 * ->profile(Profiles::fapi2Security())
 * ->clientAuthentication(new PrivateKeyJwt(KeyReference::file('/keys/client.json')))
 * ->enable(Dpop::create())
 * ```
 */
final class Fapi2SecurityProfile implements SecurityProfile
{
    public const NAME = 'fapi2-security';

    /** Section 5.4.1: PS256, ES256 and EdDSA (Ed25519). */
    private const ALGORITHMS = [SignatureAlgorithm::PS256, SignatureAlgorithm::ES256, SignatureAlgorithm::EdDSA, SignatureAlgorithm::Ed25519];

    public function name(): string
    {
        return self::NAME;
    }

    public function extends(): array
    {
        return [new OAuth21Profile()];
    }

    public function rules(): iterable
    {
        foreach ([Setting::TokenSigningAlgorithms, Setting::ClientAssertionSigningAlgorithms, Setting::RequestObjectSigningAlgorithms, Setting::DpopSigningAlgorithms] as $setting) {
            yield Rule::allow($setting, self::ALGORITHMS);
        }
        // Section 5.3.3.4: private_key_jwt or mutual TLS, no shared secrets.
        yield Rule::allow(Setting::ClientAuthenticationMethods, [
            ClientAuthenticationMethod::PrivateKeyJwt,
            ClientAuthenticationMethod::TlsClientAuth,
            ClientAuthenticationMethod::SelfSignedTlsClientAuth,
        ]);
        // Sections 5.3.3.2 and 5.3.3.3: PAR and RFC 9207.
        yield Rule::enforce(Setting::RequirePushedAuthorizationRequests);
        yield Rule::enforce(Setting::RequireIssuerParameter);
        // Section 5.3.3.5: sender-constrained access tokens.
        yield Rule::requireOneOfExtensions(['dpop', 'mtls']);
        yield Rule::constraint(new TokensMustBeSenderConstrained());
        yield Rule::constraint(new ServerMustAdvertisePkce());
    }
}
