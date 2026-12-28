<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security\Check;

use Sritterkh\OAuth\Jar\Jar;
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

        if ($configuration->hasExtension('dpop')) {
            yield new Finding('tokens.dpop', SecurityRating::Excellent, 'extensions.dpop', 'Access and refresh tokens are bound to a key of the client (DPoP): stolen tokens cannot be used.', null, 'RFC 9449');
        }
        if ($configuration->hasExtension('mtls')) {
            yield $metadata === null || $metadata->get('tls_client_certificate_bound_access_tokens') === true
                ? new Finding('tokens.mtls', SecurityRating::Excellent, 'extensions.mtls', 'Access tokens are bound to the TLS client certificate: stolen tokens cannot be used.', null, 'RFC 8705, section 3')
                : new Finding('tokens.mtls_unbound', SecurityRating::Acceptable, 'extensions.mtls', 'The client presents a certificate, but the server does not issue certificate-bound access tokens.', 'Enable certificate-bound access tokens at the server or use DPoP.', 'RFC 8705, section 3');
        }
        if (!$configuration->hasExtension('dpop') && !$configuration->hasExtension('mtls')) {
            $supported = $metadata !== null && ($metadata->dpopSigningAlgValuesSupported() !== null || $metadata->get('tls_client_certificate_bound_access_tokens') === true);
            yield new Finding(
                'tokens.bearer',
                SecurityRating::Acceptable,
                'extensions',
                'Access tokens are bearer tokens: whoever obtains them can use them.',
                $supported ? 'The server supports sender-constrained tokens: enable DPoP or mTLS.' : 'Use sender-constrained tokens (DPoP or mTLS) when the server supports them.',
                'RFC 9700, section 2.2',
                recommendationKey: $supported ? 'tokens.bearer.supported' : 'tokens.bearer.unsupported',
            );
        }

        foreach ($configuration->extensions as $extension) {
            if ($extension instanceof Jar) {
                yield $extension->unsigned
                    ? new Finding('authorization_request.jar_unsigned', SecurityRating::Weak, 'extensions.jar', 'Request objects are unsigned ("alg": "none") and protect nothing.', 'Sign request objects with the client key.', 'RFC 9101, section 10.2')
                    : new Finding('authorization_request.jar', SecurityRating::Excellent, 'extensions.jar', 'Authorization requests are signed request objects: their integrity and origin are verified by the server.', null, 'RFC 9101');
            }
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
