<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Security\Check;

use Authwerk\OAuth\Security\AssessmentSubject;
use Authwerk\OAuth\Security\Finding;
use Authwerk\OAuth\Security\SecurityCheck;
use Authwerk\OAuth\Security\SecurityRating;

/**
 * Points out stronger mechanisms the server offers but the client does not use yet.
 */
final class ServerFeatureCheck implements SecurityCheck
{
    public function assess(AssessmentSubject $subject): iterable
    {
        $configuration = $subject->configuration;
        $metadata = $subject->metadata;

        if (!$configuration->hasExtension('dpop') && !$configuration->hasExtension('mtls')) {
            $supported = $metadata !== null && ($metadata->dpopSigningAlgValuesSupported() !== null || $metadata->get('tls_client_certificate_bound_access_tokens') === true);
            yield new Finding(
                'tokens.bearer',
                SecurityRating::Acceptable,
                'extensions',
                'Access tokens are bearer tokens: whoever obtains them can use them.',
                $supported ? 'The server supports sender-constrained tokens: enable DPoP or mTLS.' : 'Use sender-constrained tokens (DPoP or mTLS) when the server supports them.',
                'RFC 9700, section 2.2',
            );
        }

        if ($metadata?->pushedAuthorizationRequestEndpoint() !== null && !$configuration->hasExtension('par')) {
            yield new Finding('authorization_request.par_available', SecurityRating::Good, 'extensions', 'The server supports pushed authorization requests, but they are not used.', 'Enable PAR to keep authorization request parameters out of the browser.', 'RFC 9126');
        }
    }
}
