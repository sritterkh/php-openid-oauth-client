<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security\Check;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Security\AssessmentSubject;
use Sritterkh\OAuth\Security\Finding;
use Sritterkh\OAuth\Security\OptionRatings;
use Sritterkh\OAuth\Security\SecurityCheck;
use Sritterkh\OAuth\Security\SecurityRanking;
use Sritterkh\OAuth\Security\SecurityRating;

/**
 * PKCE, issuer identification, accepted algorithms and timing settings.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class ProtocolCheck implements SecurityCheck
{
    public function assess(AssessmentSubject $subject): iterable
    {
        $policy = $subject->configuration->policy;

        $pkce = $subject->negotiated !== null ? $subject->negotiated->pkceMethod : ($policy->pkceMethods()[0] ?? null);
        yield $pkce === null
            ? new Finding('pkce.disabled', SecurityRating::Insecure, 'settings.pkce_methods', 'PKCE is not used: authorization codes can be injected or stolen.', 'Use an authorization server supporting PKCE with S256.', 'RFC 9700, section 2.1.1')
            : new Finding('pkce.' . $pkce, SecurityRating::fromScore(SecurityRanking::pkceMethod($pkce)), 'settings.pkce_methods', \sprintf('PKCE is used with %s.', $pkce), $pkce === 'S256' ? null : 'Use S256; "plain" does not protect against interception.', 'RFC 7636', [$pkce], 'pkce.used');

        $issuerRequired = $subject->negotiated !== null ? $subject->negotiated->issuerParameterRequired : $policy->requireIssuerParameter();
        yield $issuerRequired
            ? new Finding('issuer_identification.enforced', SecurityRating::Excellent, 'settings.require_issuer_parameter', 'Authorization responses must identify their issuer (mix-up attack protection).', null, 'RFC 9207')
            : new Finding('issuer_identification.missing', SecurityRating::Good, 'server.authorization_response_iss_parameter_supported', 'The authorization server does not advertise issuer identification in authorization responses.', 'Enable RFC 9207 support at the authorization server, especially when several servers are used.', 'RFC 9207');

        $algorithms = $policy->tokenSigningAlgorithms();
        $serverAlgorithms = $subject->metadata?->get('id_token_signing_alg_values_supported');
        if (\is_array($serverAlgorithms)) {
            $algorithms = array_values(array_filter($algorithms, static fn(SignatureAlgorithm $algorithm): bool => \in_array($algorithm->value, $serverAlgorithms, true)));
        }
        $weakest = array_reverse(SecurityRanking::sortByStrength($algorithms, SecurityRanking::signatureAlgorithm(...)))[0] ?? null;
        if ($weakest !== null) {
            $rating = SecurityRating::fromScore(SecurityRanking::signatureAlgorithm($weakest));
            yield new Finding(
                'token_signing_algorithms.weakest_' . $weakest->value,
                $rating,
                'settings.token_signing_algorithms',
                \sprintf('Tokens signed with %s are accepted.', $weakest->value),
                $rating === SecurityRating::Excellent ? null : 'Restrict the accepted algorithms to PS256, ES256 or EdDSA if the server supports them.',
                'RFC 8725, section 3.1',
                [$weakest->value],
                'token_signing_algorithms.weakest',
            );
        }

        foreach ([Setting::MaxClockSkew, Setting::TransactionLifetime] as $setting) {
            $value = $policy->integer($setting);
            $rating = OptionRatings::setting($setting, $value);
            if ($rating !== SecurityRating::Excellent && $rating !== SecurityRating::Good) {
                yield new Finding('setting.' . $setting->value, $rating, 'settings.' . $setting->value, \sprintf('The setting "%s" is %d seconds.', $setting->value, $value), 'Reduce the value to limit the window for replay and stale transactions.', null, [$setting->value, (string) $value], 'setting');
            }
        }
    }
}
