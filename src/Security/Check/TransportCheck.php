<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Security\Check;

use Authwerk\OAuth\Http\UrlPolicy;
use Authwerk\OAuth\Security\AssessmentSubject;
use Authwerk\OAuth\Security\Finding;
use Authwerk\OAuth\Security\SecurityCheck;
use Authwerk\OAuth\Security\SecurityRating;

final class TransportCheck implements SecurityCheck
{
    public function assess(AssessmentSubject $subject): iterable
    {
        $configuration = $subject->configuration;
        $urls = ['issuer' => [$configuration->issuer], 'redirect_uris' => $configuration->redirectUris];
        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'revocation_endpoint', 'introspection_endpoint'] as $endpoint) {
            $url = $subject->metadata?->get($endpoint);
            if (\is_string($url)) {
                $urls['server.' . $endpoint][] = $url;
            }
        }

        $insecure = false;
        $loopback = false;
        foreach ($urls as $where => $list) {
            foreach ($list as $url) {
                if (!UrlPolicy::isSecure($url, true)) {
                    $insecure = true;
                    yield new Finding('transport.plain_http', SecurityRating::Insecure, $where, \sprintf('"%s" does not use TLS.', $url), 'Use https for all endpoints and redirect URIs.', 'RFC 9700, section 2.6');
                } elseif (str_starts_with(strtolower($url), 'http:')) {
                    $loopback = true;
                }
            }
        }

        if ($insecure) {
            return;
        }

        yield $loopback
            ? new Finding('transport.loopback_http', SecurityRating::Good, 'settings.require_https', 'Plain HTTP is used on loopback addresses, which is acceptable for local development only.', 'Use https for all non-local deployments.', 'RFC 8252, section 7.3')
            : new Finding('transport.tls', SecurityRating::Excellent, 'settings.require_https', 'All endpoints and redirect URIs use TLS.');
    }
}
