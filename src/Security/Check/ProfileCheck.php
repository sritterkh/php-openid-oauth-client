<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security\Check;

use Sritterkh\OAuth\Profile\LegacyProfile;
use Sritterkh\OAuth\Profile\OAuth21Profile;
use Sritterkh\OAuth\Security\AssessmentSubject;
use Sritterkh\OAuth\Security\Finding;
use Sritterkh\OAuth\Security\SecurityCheck;
use Sritterkh\OAuth\Security\SecurityRating;

/**
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class ProfileCheck implements SecurityCheck
{
    public function assess(AssessmentSubject $subject): iterable
    {
        $profiles = $subject->configuration->policy->profiles;

        if (\in_array(LegacyProfile::NAME, $profiles, true)) {
            yield new Finding('profile.legacy', SecurityRating::Weak, 'profiles', 'The legacy profile disables current best practice (e.g. mandatory PKCE and TLS).', 'Use the baseline or a stricter profile once the authorization server supports it.', 'RFC 9700');

            return;
        }

        yield \in_array(OAuth21Profile::NAME, $profiles, true) || \count($profiles) > 1
            ? new Finding('profile.strict', SecurityRating::Excellent, 'profiles', \sprintf('Strict security profiles are active (%s).', implode(', ', $profiles)), parameters: [implode(', ', $profiles)])
            : new Finding('profile.baseline', SecurityRating::Good, 'profiles', 'The baseline profile (OAuth 2.0 Security Best Current Practice) is active.', 'Consider the OAuth 2.1 profile or a stricter one such as FAPI 2.0 for sensitive applications.', 'RFC 9700');
    }
}
