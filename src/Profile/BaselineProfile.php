<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;

/**
 * Current security best practice for OAuth clients (RFC 9700). Active unless the legacy profile is chosen.
 *
 * - PKCE with S256 for every authorization request (RFC 9700, section 2.1.1)
 * - TLS for all endpoints and redirect URIs, loopback addresses excepted (section 2.6)
 * - only asymmetric algorithms for tokens issued by the server; never "none"
 * - bounded clock skew and transaction lifetime
 */
final class BaselineProfile implements SecurityProfile
{
    public const NAME = 'baseline';

    public function name(): string
    {
        return self::NAME;
    }

    public function extends(): array
    {
        return [];
    }

    public function rules(): iterable
    {
        yield Rule::allow(Setting::TokenSigningAlgorithms, [
            SignatureAlgorithm::PS256, SignatureAlgorithm::ES256, SignatureAlgorithm::EdDSA, SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::RS256, SignatureAlgorithm::PS384, SignatureAlgorithm::PS512, SignatureAlgorithm::ES384,
            SignatureAlgorithm::ES512, SignatureAlgorithm::RS384, SignatureAlgorithm::RS512,
        ]);
        yield Rule::allow(Setting::PkceMethods, ['S256']);
        yield Rule::enforce(Setting::RequirePkce);
        yield Rule::enforce(Setting::RequireHttps);
        yield Rule::maximum(Setting::MaxClockSkew, 120);
        yield Rule::maximum(Setting::TransactionLifetime, 3600);
    }
}
