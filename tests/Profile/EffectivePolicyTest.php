<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Profile;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Profile\BaselineProfile;
use Sritterkh\OAuth\Profile\Constraint\ServerMustAdvertisePkce;
use Sritterkh\OAuth\Profile\EffectivePolicy;
use Sritterkh\OAuth\Profile\LegacyProfile;
use Sritterkh\OAuth\Profile\OAuth21Profile;
use Sritterkh\OAuth\Profile\PolicyBuilder;
use Sritterkh\OAuth\Profile\Profiles;
use Sritterkh\OAuth\Profile\Rule;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OAuth\Tests\Fixtures\TestProfile;

#[CoversClass(EffectivePolicy::class)]
#[CoversClass(PolicyBuilder::class)]
#[CoversClass(BaselineProfile::class)]
#[CoversClass(OAuth21Profile::class)]
#[CoversClass(LegacyProfile::class)]
#[CoversClass(Profiles::class)]
#[CoversClass(Rule::class)]
#[CoversClass(Setting::class)]
#[CoversClass(Violation::class)]
final class EffectivePolicyTest extends TestCase
{
    #[Test]
    public function theBaselineIsAppliedByDefault(): void
    {
        $policy = EffectivePolicy::create([]);

        self::assertSame(['baseline'], $policy->profiles);
        self::assertTrue($policy->requirePkce());
        self::assertSame(['S256'], $policy->pkceMethods());
        self::assertTrue($policy->requireHttps());
        self::assertFalse($policy->requireIssuerParameter());
        self::assertSame(60, $policy->maxClockSkew());
        self::assertSame(600, $policy->transactionLifetime());
        self::assertNotContains(SignatureAlgorithm::HS256, $policy->tokenSigningAlgorithms());
        self::assertSame(SignatureAlgorithm::PS256, $policy->tokenSigningAlgorithms()[0]);
        self::assertContains(SignatureAlgorithm::HS256, $policy->clientAssertionSigningAlgorithms());
        self::assertTrue($policy->allowsClientAuthenticationMethod(ClientAuthenticationMethod::ClientSecretBasic));
    }

    #[Test]
    public function oauth21ExtendsTheBaselineAndAddsAMetadataConstraint(): void
    {
        $policy = EffectivePolicy::create([Profiles::oauth21()]);

        self::assertSame(['baseline', 'oauth21'], $policy->profiles);
        self::assertCount(1, $policy->constraints());
        self::assertInstanceOf(ServerMustAdvertisePkce::class, $policy->constraints()[0]['constraint']);
        self::assertSame('oauth21', $policy->constraints()[0]['profile']);
    }

    #[Test]
    public function theLegacyProfileReplacesTheBaseline(): void
    {
        $policy = EffectivePolicy::create([Profiles::legacy()]);

        self::assertSame(['legacy'], $policy->profiles);
        self::assertFalse($policy->requirePkce());
        self::assertSame(['S256'], $policy->pkceMethods());
        self::assertFalse($policy->requireHttps());
        self::assertContains(SignatureAlgorithm::HS256, $policy->tokenSigningAlgorithms());

        $relaxed = EffectivePolicy::create([Profiles::legacy()], [Setting::PkceMethods->value => ['S256', 'plain'], Setting::MaxClockSkew->value => 600]);
        self::assertSame(['S256', 'plain'], $relaxed->pkceMethods());
        self::assertSame(600, $relaxed->maxClockSkew());
    }

    #[Test]
    public function legacyCannotBeCombinedWithBaselineBasedProfiles(): void
    {
        $violations = self::violations([Profiles::legacy(), Profiles::oauth21()]);

        self::assertStringContainsString('cannot be combined', $violations[0]->message);
    }

    #[Test]
    public function profilesAreDeduplicatedAndParentsComeFirst(): void
    {
        $child = new TestProfile('child', [], [Profiles::oauth21()]);

        self::assertSame(['baseline', 'oauth21', 'child'], EffectivePolicy::create([$child, Profiles::oauth21(), Profiles::baseline()])->profiles);
    }

    #[Test]
    public function configuredValuesWithinTheRulesAreUsed(): void
    {
        $policy = EffectivePolicy::create([], [
            Setting::MaxClockSkew->value => 30,
            Setting::RequireIssuerParameter->value => true,
            Setting::TokenSigningAlgorithms->value => [SignatureAlgorithm::ES256, 'PS256'],
            Setting::RequirePkce->value => true,
        ]);

        self::assertSame(30, $policy->maxClockSkew());
        self::assertTrue($policy->requireIssuerParameter());
        self::assertSame([SignatureAlgorithm::ES256, SignatureAlgorithm::PS256], $policy->tokenSigningAlgorithms());
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function invalidConfigurations(): iterable
    {
        yield 'clock skew above the maximum' => [[Setting::MaxClockSkew->value => 300], 'outside the range allowed by the active profiles (-∞ to 120)'];
        yield 'plain PKCE' => [[Setting::PkceMethods->value => ['plain']], 'The value(s) "plain" are not allowed'];
        yield 'HMAC-signed tokens' => [[Setting::TokenSigningAlgorithms->value => ['RS256', 'HS256']], '"HS256" are not allowed'];
        yield 'PKCE disabled' => [[Setting::RequirePkce->value => false], 'enforced by the profile "baseline"'];
        yield 'HTTP allowed' => [[Setting::RequireHttps->value => false], 'enforced by the profile "baseline"'];
        yield 'empty list' => [[Setting::PkceMethods->value => []], 'non-empty list'];
        yield 'integer for a list' => [[Setting::PkceMethods->value => 1], 'non-empty list'];
        yield 'integer for a flag' => [[Setting::RequirePkce->value => 1], 'boolean value is required'];
        yield 'list for an integer' => [[Setting::MaxClockSkew->value => ['60']], 'integer value is required'];
    }

    /**
     * @param array<string, mixed> $configured
     */
    #[Test]
    #[DataProvider('invalidConfigurations')]
    public function configuredValuesViolatingTheRulesAreRejected(array $configured, string $message): void
    {
        /** @var array<string, list<string>|bool|int> $configured */
        $violations = self::violations([], $configured);

        self::assertCount(1, $violations);
        self::assertSame('configuration', $violations[0]->source);
        self::assertStringContainsString($message, $violations[0]->message);
    }

    #[Test]
    public function allViolationsAreReportedAtOnce(): void
    {
        self::assertCount(3, self::violations([], [
            Setting::MaxClockSkew->value => 300,
            Setting::RequirePkce->value => false,
            Setting::PkceMethods->value => ['plain'],
        ]));
    }

    #[Test]
    public function listsAreIntersectedAcrossProfiles(): void
    {
        $policy = EffectivePolicy::create([
            new TestProfile('a', [Rule::allow(Setting::TokenSigningAlgorithms, ['PS256', 'ES256', 'HS256'])]),
            new TestProfile('b', [Rule::allow(Setting::TokenSigningAlgorithms, [SignatureAlgorithm::ES256, SignatureAlgorithm::RS256])]),
        ]);

        self::assertSame([SignatureAlgorithm::ES256], $policy->tokenSigningAlgorithms());
    }

    #[Test]
    public function anEmptyIntersectionIsAConflict(): void
    {
        $violations = self::violations([new TestProfile('strict', [Rule::allow(Setting::TokenSigningAlgorithms, ['HS256'])])]);

        self::assertStringContainsString('allow no value at all', $violations[0]->message);
        self::assertSame('strict', $violations[0]->source);
    }

    #[Test]
    public function theStrictestBoundsWin(): void
    {
        $policy = EffectivePolicy::create([
            new TestProfile('a', [Rule::maximum(Setting::MaxClockSkew, 30), Rule::minimum(Setting::TransactionLifetime, 100)]),
            new TestProfile('b', [Rule::maximum(Setting::MaxClockSkew, 90), Rule::minimum(Setting::TransactionLifetime, 50)]),
        ]);

        self::assertSame(30, $policy->maxClockSkew(), 'the default of 60 is capped by the maximum');
        self::assertSame(600, $policy->transactionLifetime());
        self::assertSame(['value' => 600, 'min' => 100, 'max' => 3600], $policy->describe()['settings']['transaction_lifetime']);
    }

    #[Test]
    public function contradictingBoundsAreAConflict(): void
    {
        $violations = self::violations([new TestProfile('a', [Rule::minimum(Setting::MaxClockSkew, 200)])]);

        self::assertStringContainsString('between 200 and 120', $violations[0]->message);
    }

    #[Test]
    public function defaultsOfProfilesApplyAndMustSatisfyTheRules(): void
    {
        $policy = EffectivePolicy::create([new TestProfile('a', [Rule::default(Setting::MaxClockSkew, 10), Rule::default(Setting::RequireIssuerParameter, true)])]);
        self::assertSame(10, $policy->maxClockSkew());
        self::assertTrue($policy->requireIssuerParameter());

        $violations = self::violations([new TestProfile('a', [Rule::default(Setting::MaxClockSkew, 500)])]);
        self::assertSame('a', $violations[0]->source);
    }

    #[Test]
    public function extensionRulesAreCombinedAndChecked(): void
    {
        $policy = EffectivePolicy::create([new TestProfile('fapi', [
            Rule::requireExtension('par'),
            Rule::forbidExtension('legacy-thing'),
            Rule::requireOneOfExtensions(['dpop', 'mtls']),
        ])]);

        self::assertSame([], $policy->checkExtensions(['par', 'dpop']));
        $messages = \array_map(static fn(Violation $violation): string => $violation->message, $policy->checkExtensions(['legacy-thing']));
        self::assertSame([
            'The extension "par" is required.',
            'The extension "legacy-thing" is not allowed.',
            'One of the extensions "dpop", "mtls" is required.',
        ], $messages);
    }

    #[Test]
    public function contradictingExtensionRulesAreConflicts(): void
    {
        $violations = self::violations([
            new TestProfile('a', [Rule::requireExtension('par'), Rule::requireOneOfExtensions(['dpop', 'mtls'])]),
            new TestProfile('b', [Rule::forbidExtension('par'), Rule::forbidExtension('dpop'), Rule::forbidExtension('mtls')]),
        ]);

        self::assertCount(2, $violations);
        self::assertStringContainsString('"par" is required, but forbidden by the profile "b"', $violations[0]->message);
        self::assertStringContainsString('All of the extensions "dpop", "mtls" are forbidden', $violations[1]->message);
    }

    #[Test]
    public function cyclicProfilesAreDetected(): void
    {
        $profile = new CyclicProfile();

        $violations = self::violations([$profile]);

        self::assertStringContainsString('cyclic -> cyclic', $violations[0]->message);
    }

    #[Test]
    public function theDescriptionListsEverySetting(): void
    {
        $description = EffectivePolicy::create([new TestProfile('a', [Rule::requireExtension('par'), Rule::forbidExtension('x'), Rule::requireOneOfExtensions(['dpop'])])])->describe();

        self::assertSame(['baseline', 'a'], $description['profiles']);
        self::assertSame(['par'], $description['required_extensions']);
        self::assertSame(['x'], $description['forbidden_extensions']);
        self::assertSame([['dpop']], $description['require_one_of_extensions']);
        self::assertCount(\count(Setting::cases()), $description['settings']);
        self::assertSame(['value' => ['S256'], 'allowed' => ['S256']], $description['settings']['pkce_methods']);
        self::assertSame(['value' => true, 'enforced' => true], $description['settings']['require_pkce']);
        self::assertSame(['value' => false, 'enforced' => false], $description['settings']['require_issuer_parameter']);
        self::assertSame(['value' => 60, 'min' => null, 'max' => 120], $description['settings']['max_clock_skew']);
        self::assertContains('HS256', $description['settings']['client_assertion_signing_algorithms']['allowed'] ?? []);
    }

    #[Test]
    public function genericAccessorsReturnDefaultsForUnknownTypes(): void
    {
        $policy = EffectivePolicy::create([]);

        self::assertSame([], $policy->list(Setting::MaxClockSkew));
        self::assertSame(0, $policy->integer(Setting::PkceMethods));
        self::assertFalse($policy->flag(Setting::MaxClockSkew));
    }

    /**
     * @param list<\Sritterkh\OAuth\Profile\SecurityProfile> $profiles
     * @param array<string, list<string>|bool|int>        $configured
     *
     * @return non-empty-list<Violation>
     */
    private static function violations(array $profiles, array $configured = []): array
    {
        try {
            EffectivePolicy::create($profiles, $configured);
        } catch (ProfileViolationException $e) {
            return $e->violations;
        }

        self::fail('Expected a profile violation.');
    }
}
