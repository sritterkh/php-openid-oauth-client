<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Profile;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Profile\ProfileRegistry;
use Sritterkh\OAuth\Profile\Rule;
use Sritterkh\OAuth\Profile\RuleType;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Profile\SettingKind;
use Sritterkh\OAuth\Tests\Fixtures\TestProfile;

#[CoversClass(Rule::class)]
#[CoversClass(ProfileRegistry::class)]
#[CoversClass(Setting::class)]
final class RuleAndRegistryTest extends TestCase
{
    #[Test]
    public function rulesValidateTheKindOfSetting(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('"require_pkce" cannot be used with this rule');

        Rule::allow(Setting::RequirePkce, ['S256']);
    }

    #[Test]
    public function enforceRequiresAFlag(): void
    {
        $this->expectException(InvalidArgumentException::class);

        Rule::enforce(Setting::MaxClockSkew);
    }

    #[Test]
    public function defaultsRequireTheRightType(): void
    {
        $this->expectException(InvalidArgumentException::class);

        Rule::default(Setting::MaxClockSkew, true);
    }

    #[Test]
    public function allowNormalizesEnumsAndDuplicates(): void
    {
        $rule = Rule::allow(Setting::ClientAuthenticationMethods, [\Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod::PrivateKeyJwt, 'private_key_jwt', 'tls_client_auth']);

        self::assertSame(RuleType::Allow, $rule->type);
        self::assertSame(['private_key_jwt', 'tls_client_auth'], $rule->value);
    }

    #[Test]
    public function settingsDescribeTheirKindAndDefaults(): void
    {
        self::assertSame(SettingKind::List, Setting::PkceMethods->kind());
        self::assertSame(SettingKind::Flag, Setting::RequireHttps->kind());
        self::assertSame(SettingKind::Integer, Setting::TransactionLifetime->kind());
        self::assertSame(['S256', 'plain'], Setting::PkceMethods->defaultValue());
        self::assertFalse(Setting::RequireHttps->defaultValue());
        self::assertSame(60, Setting::MaxClockSkew->defaultValue());
        self::assertSame(600, Setting::TransactionLifetime->defaultValue());
        self::assertSame([], Setting::RequireHttps->universe());
        self::assertContains('self_signed_tls_client_auth', Setting::ClientAuthenticationMethods->universe());
    }

    #[Test]
    public function theRegistryKnowsTheBuiltInProfiles(): void
    {
        $registry = new ProfileRegistry();

        self::assertSame(['baseline', 'oauth21', 'fapi2-security', 'legacy'], $registry->names());
        self::assertSame('oauth21', $registry->get('oauth21')->name());
    }

    #[Test]
    public function customProfilesCanBeRegistered(): void
    {
        $registry = new ProfileRegistry(new TestProfile('bank'));
        $registry->register(new TestProfile('health'));

        self::assertSame('bank', $registry->get('bank')->name());
        self::assertSame('health', $registry->get('health')->name());
    }

    #[Test]
    public function unknownProfilesAreConfigurationErrors(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('Known profiles: baseline, oauth21, fapi2-security, legacy');

        new ProfileRegistry()->get('fapi1');
    }
}
