<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Security;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Security\OptionRatings;
use Sritterkh\OAuth\Security\SecurityRating;

#[CoversClass(OptionRatings::class)]
final class OptionRatingsTest extends TestCase
{
    #[Test]
    public function optionsAreListedStrongestFirstWithRatings(): void
    {
        $methods = OptionRatings::clientAuthenticationMethods();
        self::assertSame('private_key_jwt', array_key_first($methods));
        self::assertSame('none', array_key_last($methods));
        self::assertSame(SecurityRating::Excellent, $methods['private_key_jwt']['rating']);
        self::assertSame(SecurityRating::Acceptable, $methods['client_secret_basic']['rating']);

        $algorithms = OptionRatings::signatureAlgorithms();
        self::assertSame('EdDSA', array_key_first($algorithms));
        self::assertSame(SecurityRating::Weak, $algorithms['HS256']['rating']);

        self::assertSame(SecurityRating::Weak, OptionRatings::pkceMethods()['plain']['rating']);
        self::assertSame(['fapi2-security', 'oauth21', 'baseline', 'legacy'], array_keys(OptionRatings::profiles()));
        self::assertSame(SecurityRating::Weak, OptionRatings::profiles()['legacy']['rating']);
    }

    /**
     * @return iterable<string, array{Setting, list<string>|bool|int, SecurityRating}>
     */
    public static function settingValues(): iterable
    {
        yield 'https required' => [Setting::RequireHttps, true, SecurityRating::Excellent];
        yield 'https optional' => [Setting::RequireHttps, false, SecurityRating::Insecure];
        yield 'pkce optional' => [Setting::RequirePkce, false, SecurityRating::Weak];
        yield 'iss optional' => [Setting::RequireIssuerParameter, false, SecurityRating::Good];
        yield 'iss required' => [Setting::RequireIssuerParameter, true, SecurityRating::Excellent];
        yield 'par used' => [Setting::PushedAuthorizationRequests, true, SecurityRating::Excellent];
        yield 'par disabled' => [Setting::PushedAuthorizationRequests, false, SecurityRating::Good];
        yield 'par required' => [Setting::RequirePushedAuthorizationRequests, true, SecurityRating::Excellent];
        yield 'par optional' => [Setting::RequirePushedAuthorizationRequests, false, SecurityRating::Good];
        yield 'skew 30' => [Setting::MaxClockSkew, 30, SecurityRating::Excellent];
        yield 'skew 60' => [Setting::MaxClockSkew, 60, SecurityRating::Good];
        yield 'skew 120' => [Setting::MaxClockSkew, 120, SecurityRating::Acceptable];
        yield 'skew 600' => [Setting::MaxClockSkew, 600, SecurityRating::Weak];
        yield 'skew invalid' => [Setting::MaxClockSkew, true, SecurityRating::Insecure];
        yield 'lifetime 600' => [Setting::TransactionLifetime, 600, SecurityRating::Excellent];
        yield 'lifetime 1800' => [Setting::TransactionLifetime, 1800, SecurityRating::Acceptable];
        yield 'lifetime 3600' => [Setting::TransactionLifetime, 3600, SecurityRating::Weak];
        yield 'lifetime invalid' => [Setting::TransactionLifetime, [], SecurityRating::Insecure];
        yield 'pkce methods with plain' => [Setting::PkceMethods, ['S256', 'plain'], SecurityRating::Weak];
        yield 'pkce methods empty' => [Setting::PkceMethods, [], SecurityRating::Insecure];
        yield 'pkce methods invalid' => [Setting::PkceMethods, 1, SecurityRating::Insecure];
        yield 'algorithms with RS256' => [Setting::TokenSigningAlgorithms, ['PS256', 'RS256'], SecurityRating::Acceptable];
        yield 'algorithms unknown' => [Setting::ClientAssertionSigningAlgorithms, ['none'], SecurityRating::Insecure];
        yield 'algorithms invalid' => [Setting::TokenSigningAlgorithms, false, SecurityRating::Insecure];
        yield 'methods with post' => [Setting::ClientAuthenticationMethods, ['private_key_jwt', 'client_secret_post'], SecurityRating::Weak];
        yield 'methods unknown' => [Setting::ClientAuthenticationMethods, ['magic'], SecurityRating::Insecure];
        yield 'methods invalid' => [Setting::ClientAuthenticationMethods, 3, SecurityRating::Insecure];
    }

    /**
     * @param list<string>|bool|int $value
     */
    #[Test]
    #[DataProvider('settingValues')]
    public function settingValuesAreRated(Setting $setting, array|bool|int $value, SecurityRating $expected): void
    {
        self::assertSame($expected, OptionRatings::setting($setting, $value));
    }
}
