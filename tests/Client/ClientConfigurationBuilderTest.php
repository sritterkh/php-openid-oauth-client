<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Client;

use Closure;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\ClientAuth\ClientAuthentication;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationContext;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\ClientAuth\ClientSecretJwt;
use Sritterkh\OAuth\ClientAuth\NoClientAuthentication;
use Sritterkh\OAuth\ClientAuth\PrivateKeyJwt;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Metadata\DiscoveryMode;
use Sritterkh\OAuth\Profile\Constraint;
use Sritterkh\OAuth\Profile\EffectivePolicy;
use Sritterkh\OAuth\Profile\Profiles;
use Sritterkh\OAuth\Profile\Rule;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestExtension;
use Sritterkh\OAuth\Tests\Fixtures\TestProfile;

#[CoversClass(ClientConfiguration::class)]
#[CoversClass(ClientConfigurationBuilder::class)]
final class ClientConfigurationBuilderTest extends TestCase
{
    #[Test]
    public function aMinimalConfigurationHasSecureDefaults(): void
    {
        $configuration = ClientConfiguration::builder('minimal')
            ->issuer('https://op.example')
            ->clientId('client')
            ->build();

        self::assertSame('minimal', $configuration->name);
        self::assertSame('https://op.example', $configuration->issuer);
        self::assertInstanceOf(NoClientAuthentication::class, $configuration->authentication);
        self::assertSame(DiscoveryMode::Auto, $configuration->discoveryMode);
        self::assertSame(3600, $configuration->metadataCacheTtl);
        self::assertNull($configuration->staticMetadata);
        self::assertSame(['baseline'], $configuration->policy->profiles);
        self::assertSame([], $configuration->redirectUris);
        self::assertSame([], $configuration->scopes);
    }

    #[Test]
    public function allOptionsAreApplied(): void
    {
        $extension = new TestExtension('ext');
        $configuration = ClientConfiguration::builder('full')
            ->issuer('https://op.example', DiscoveryMode::OpenIdConnect)
            ->metadataCacheTtl(60)
            ->clientId('client')
            ->clientAuthentication(new PrivateKeyJwt(KeyReference::file('/k.json')))
            ->redirectUri('https://rp.example/a')
            ->redirectUri('https://rp.example/b')
            ->redirectUri('https://rp.example/a')
            ->scopes('openid', 'profile', 'openid')
            ->profile(Profiles::oauth21())
            ->enable($extension)
            ->setting(Setting::MaxClockSkew, 10)
            ->build();

        self::assertSame(DiscoveryMode::OpenIdConnect, $configuration->discoveryMode);
        self::assertSame(60, $configuration->metadataCacheTtl);
        self::assertSame(['https://rp.example/a', 'https://rp.example/b'], $configuration->redirectUris);
        self::assertSame(['openid', 'profile'], $configuration->scopes);
        self::assertSame(['baseline', 'oauth21'], $configuration->policy->profiles);
        self::assertSame(10, $configuration->policy->maxClockSkew());
        self::assertSame($extension, $configuration->extension('ext'));
        self::assertTrue($configuration->hasExtension('ext'));
        self::assertNull($configuration->extension('other'));
    }

    #[Test]
    public function redirectUrisAreSelectedFromTheConfiguredOnes(): void
    {
        $configuration = TestClients::configuration(customize: static fn(ClientConfigurationBuilder $builder) => $builder->redirectUri('https://rp.example/other'));

        self::assertSame(TestClients::REDIRECT_URI, $configuration->redirectUri());
        self::assertSame('https://rp.example/other', $configuration->redirectUri('https://rp.example/other'));

        $this->expectException(ConfigurationException::class);
        $configuration->redirectUri('https://evil.example/callback');
    }

    #[Test]
    public function aMissingRedirectUriIsAConfigurationError(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('has no redirect URI');

        ClientConfiguration::builder('x')->issuer('https://op.example')->clientId('c')->build()->redirectUri();
    }

    #[Test]
    public function staticMetadataProvidesTheIssuer(): void
    {
        $configuration = ClientConfiguration::builder('static')
            ->metadata(AuthorizationServerMetadata::fromArray(TestClients::metadataArray()))
            ->clientId('c')
            ->build();

        self::assertSame(TestClients::ISSUER, $configuration->issuer);
        self::assertNotNull($configuration->staticMetadata);
    }

    /**
     * @return iterable<string, array{Closure(ClientConfigurationBuilder): mixed, string}>
     */
    public static function invalidConfigurations(): iterable
    {
        yield 'no issuer' => [static fn(ClientConfigurationBuilder $b) => $b->clientId('c'), 'needs an issuer'];
        yield 'relative issuer' => [static fn(ClientConfigurationBuilder $b) => $b->issuer('op.example')->clientId('c'), 'needs an issuer'];
        yield 'issuer with query' => [static fn(ClientConfigurationBuilder $b) => $b->issuer('https://op.example?a=b')->clientId('c'), 'needs an issuer'];
        yield 'no client ID' => [static fn(ClientConfigurationBuilder $b) => $b->issuer('https://op.example'), 'needs a client ID'];
        yield 'empty client ID' => [static fn(ClientConfigurationBuilder $b) => $b->issuer('https://op.example')->clientId(''), 'needs a client ID'];
        yield 'relative redirect URI' => [static fn(ClientConfigurationBuilder $b) => $b->issuer('https://op.example')->clientId('c')->redirectUri('/callback'), 'must be an absolute'];
        yield 'redirect URI with fragment' => [static fn(ClientConfigurationBuilder $b) => $b->issuer('https://op.example')->clientId('c')->redirectUri('https://rp.example/#x'), 'must be an absolute'];
        yield 'negative cache TTL' => [static fn(ClientConfigurationBuilder $b) => $b->issuer('https://op.example')->clientId('c')->metadataCacheTtl(-1), 'must not be negative'];
        yield 'issuer differs from metadata' => [
            static fn(ClientConfigurationBuilder $b) => $b->issuer('https://other.example')->metadata(AuthorizationServerMetadata::fromArray(TestClients::metadataArray()))->clientId('c'),
            'does not match the issuer of its metadata',
        ];
    }

    /**
     * @param Closure(ClientConfigurationBuilder): mixed $configure
     */
    #[Test]
    #[\PHPUnit\Framework\Attributes\DataProvider('invalidConfigurations')]
    public function invalidConfigurationsAreRejected(Closure $configure, string $message): void
    {
        $builder = ClientConfiguration::builder('invalid');
        $configure($builder);

        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage($message);

        $builder->build();
    }

    #[Test]
    public function plainHttpViolatesTheBaselineExceptForLoopbackRedirects(): void
    {
        $messages = self::violationMessages(static fn(ClientConfigurationBuilder $b) => $b
            ->issuer('http://op.example')
            ->clientId('c')
            ->redirectUri('http://rp.example/callback')
            ->redirectUri('http://localhost:8080/callback'));

        self::assertSame([
            'The issuer "http://op.example" must use https.',
            'The redirect URI "http://rp.example/callback" must use https (or a loopback address).',
        ], $messages);
    }

    #[Test]
    public function theLegacyProfileAllowsPlainHttp(): void
    {
        $configuration = ClientConfiguration::builder('legacy')
            ->issuer('http://op.internal')
            ->clientId('c')
            ->redirectUri('http://rp.internal/callback')
            ->profile(Profiles::legacy())
            ->build();

        self::assertFalse($configuration->policy->requireHttps());
    }

    #[Test]
    public function disallowedClientAuthenticationIsRejected(): void
    {
        $profile = new TestProfile('strict', [Rule::allow(Setting::ClientAuthenticationMethods, [ClientAuthenticationMethod::PrivateKeyJwt])]);

        $messages = self::violationMessages(static fn(ClientConfigurationBuilder $b) => $b->issuer('https://op.example')->clientId('c')->profile($profile));

        self::assertSame(['The client authentication method "none" is not allowed.'], $messages);
    }

    #[Test]
    public function mtlsClientAuthenticationRequiresTheMtlsExtension(): void
    {
        $tls = new class implements ClientAuthentication {
            public function methods(): array
            {
                return [ClientAuthenticationMethod::TlsClientAuth];
            }

            public function validate(EffectivePolicy $policy): array
            {
                return [];
            }

            public function authenticate(FormRequest $request, ClientAuthenticationContext $context): FormRequest
            {
                return $request;
            }
        };

        $messages = self::violationMessages(static fn(ClientConfigurationBuilder $b) => $b->issuer('https://op.example')->clientId('c')->clientAuthentication($tls));

        self::assertSame(['The client authentication method "tls_client_auth" requires the "mtls" extension.'], $messages);
    }

    #[Test]
    public function clientAuthenticationIsValidatedAgainstThePolicy(): void
    {
        $profile = new TestProfile('strict', [Rule::allow(Setting::ClientAssertionSigningAlgorithms, ['PS256', 'ES256'])]);

        $messages = self::violationMessages(static fn(ClientConfigurationBuilder $b) => $b
            ->issuer('https://op.example')
            ->clientId('c')
            ->clientAuthentication(new ClientSecretJwt(SecretReference::plain('s'), SignatureAlgorithm::HS512))
            ->profile($profile));

        self::assertSame(['The client assertion algorithm "HS512" is not allowed by the active profiles.'], $messages);
    }

    #[Test]
    public function extensionsAndConstraintsAreChecked(): void
    {
        $constraint = new class implements Constraint {
            public function checkConfiguration(ClientConfiguration $configuration): array
            {
                return ['Constraint says no.'];
            }

            public function checkMetadata(AuthorizationServerMetadata $metadata, ClientConfiguration $configuration): array
            {
                return [];
            }
        };
        $profile = new TestProfile('custom', [Rule::requireExtension('par'), Rule::constraint($constraint)]);

        $messages = self::violationMessages(static fn(ClientConfigurationBuilder $b) => $b
            ->issuer('https://op.example')
            ->clientId('c')
            ->profile($profile)
            ->enable(new TestExtension('ext', ['Extension says no.'])));

        self::assertSame(['The extension "par" is required.', 'Extension says no.', 'Constraint says no.'], $messages);
    }

    /**
     * @param Closure(ClientConfigurationBuilder): mixed $configure
     *
     * @return list<string>
     */
    private static function violationMessages(Closure $configure): array
    {
        $builder = ClientConfiguration::builder('test');
        $configure($builder);

        try {
            $builder->build();
        } catch (ProfileViolationException $e) {
            return \array_map(static fn(Violation $violation): string => $violation->message, $e->violations);
        }

        self::fail('Expected a profile violation.');
    }
}
