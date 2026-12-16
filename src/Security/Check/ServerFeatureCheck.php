<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security\Check;

use Sritterkh\OAuth\Security\AssessmentSubject;
use Sritterkh\OAuth\Security\Finding;
use Sritterkh\OAuth\Security\SecurityCheck;
use Sritterkh\OAuth\Security\SecurityRating;

/**
 * Points out stronger mechanisms the server offers but the client does not use yet.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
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

        $usesPar = $subject->negotiated?->pushedAuthorizationRequests;
        $serverSupportsPar = $metadata?->pushedAuthorizationRequestEndpoint() !== null;
        yield match (true) {
            $usesPar === true => new Finding('authorization_request.par', SecurityRating::Excellent, 'settings.pushed_authorization_requests', 'Authorization requests are pushed to the server; the browser only carries a reference.', null, 'RFC 9126'),
            !$configuration->policy->usePushedAuthorizationRequests() => new Finding('authorization_request.par_disabled', SecurityRating::Good, 'settings.pushed_authorization_requests', 'Pushed authorization requests are disabled.', 'Enable PAR to keep authorization request parameters out of the browser.', 'RFC 9126'),
            $metadata !== null && !$serverSupportsPar => new Finding('authorization_request.par_unsupported', SecurityRating::Good, 'server.pushed_authorization_request_endpoint', 'The server does not support pushed authorization requests.', 'Enable PAR (RFC 9126) at the authorization server if possible.', 'RFC 9126'),
            default => new Finding('authorization_request.par_when_supported', SecurityRating::Good, 'settings.pushed_authorization_requests', 'Pushed authorization requests are used if the server supports them.', null, 'RFC 9126'),
        };
    }
}
