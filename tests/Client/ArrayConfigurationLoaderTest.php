<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Client;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\Client\ArrayConfigurationLoader;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Extension\ExtensionRegistry;
use Sritterkh\OAuth\Metadata\DiscoveryMode;
use Sritterkh\OAuth\Mtls\Mtls;
use Sritterkh\OAuth\Profile\ProfileRegistry;
use Sritterkh\OAuth\Tests\Fixtures\MockHttpClient;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestExtension;
use Sritterkh\OAuth\Tests\Fixtures\TestProfile;

#[CoversClass(ArrayConfigurationLoader::class)]
#[CoversClass(ExtensionRegistry::class)]
final class ArrayConfigurationLoaderTest extends TestCase
{
    #[Test]
    public function itLoadsACompleteConfiguration(): void
    {
        $extensions = new ExtensionRegistry();
        $extensions->register('ext', static fn(): TestExtension => new TestExtension('ext'));

        $configuration = ClientConfiguration::fromArray('frontend', [
            'schema' => 1,
            'issuer' => 'https://op.example/realms/main',
            'discovery' => 'openid',
            'metadata_cache_ttl' => 120,
            'client' => [
                'id' => 'website',
                'authentication' => ['method' => 'private_key_jwt', 'key' => 'file:///etc/keys/client.json', 'algorithm' => 'ES256'],
            ],
            'redirect_uris' => ['https://www.example.com/callback'],
            'scopes' => 'openid profile  email',
            'profiles' => ['oauth21', 'custom'],
            'settings' => ['max_clock_skew' => 30, 'require_issuer_parameter' => true, 'token_signing_algorithms' => ['ES256']],
            'extensions' => ['ext' => true, 'disabled' => false],
        ], new ProfileRegistry(new TestProfile('custom')), $extensions);

        self::assertSame('https://op.example/realms/main', $configuration->issuer);
        self::assertSame(DiscoveryMode::OpenIdConnect, $configuration->discoveryMode);
        self::assertSame(120, $configuration->metadataCacheTtl);
        self::assertSame('website', $configuration->clientId);
        self::assertSame(ClientAuthenticationMethod::PrivateKeyJwt, $configuration->authentication->methods()[0]);
        self::assertSame(['https://www.example.com/callback'], $configuration->redirectUris);
        self::assertSame(['openid', 'profile', 'email'], $configuration->scopes);
        self::assertSame(['baseline', 'oauth21', 'custom'], $configuration->policy->profiles);
        self::assertSame(30, $configuration->policy->maxClockSkew());
        self::assertTrue($configuration->policy->requireIssuerParameter());
        self::assertSame([SignatureAlgorithm::ES256], $configuration->policy->tokenSigningAlgorithms());
        self::assertTrue($configuration->hasExtension('ext'));
    }

    #[Test]
    public function staticMetadataCanReplaceTheIssuer(): void
    {
        $configuration = ClientConfiguration::fromArray('static', [
            'metadata' => TestClients::metadataArray(),
            'client' => ['id' => 'c', 'authentication' => ['method' => 'client_secret_basic', 'secret' => 'env://SECRET']],
            'scopes' => ['api'],
        ]);

        self::assertSame(TestClients::ISSUER, $configuration->issuer);
        self::assertSame(['api'], $configuration->scopes);
        self::assertSame(ClientAuthenticationMethod::ClientSecretBasic, $configuration->authentication->methods()[0]);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, ClientAuthenticationMethod}>
     */
    public static function authenticationMethods(): iterable
    {
        yield 'default' => [[], ClientAuthenticationMethod::None];
        yield 'none' => [['method' => 'none'], ClientAuthenticationMethod::None];
        yield 'no method and no credentials' => [[], ClientAuthenticationMethod::None];
        yield 'no method with secret' => [['secret' => 'env://S'], ClientAuthenticationMethod::ClientSecretJwt];
        yield 'no method with key' => [['key' => 'env://K'], ClientAuthenticationMethod::PrivateKeyJwt];
        yield 'auto without credentials' => [['method' => 'auto'], ClientAuthenticationMethod::None];
        yield 'auto with key and secret' => [['method' => 'auto', 'secret' => 'env://S', 'key' => 'env://K'], ClientAuthenticationMethod::PrivateKeyJwt];
        yield 'auto with secret' => [['method' => 'auto', 'secret' => 'env://S'], ClientAuthenticationMethod::ClientSecretJwt];
        yield 'client_secret_basic' => [['method' => 'client_secret_basic', 'secret' => 'plain:s'], ClientAuthenticationMethod::ClientSecretBasic];
        yield 'client_secret_post' => [['method' => 'client_secret_post', 'secret' => 'env://S'], ClientAuthenticationMethod::ClientSecretPost];
        yield 'client_secret_jwt' => [['method' => 'client_secret_jwt', 'secret' => 'file:///s'], ClientAuthenticationMethod::ClientSecretJwt];
        yield 'client_secret_jwt HS512' => [['method' => 'client_secret_jwt', 'secret' => 'file:///s', 'algorithm' => 'HS512'], ClientAuthenticationMethod::ClientSecretJwt];
        yield 'private_key_jwt' => [['method' => 'private_key_jwt', 'key' => 'env://KEY'], ClientAuthenticationMethod::PrivateKeyJwt];
        yield 'private_key_jwt with passphrase' => [['method' => 'private_key_jwt', 'key' => 'file:///key.pem', 'key_passphrase' => 'env://PASS'], ClientAuthenticationMethod::PrivateKeyJwt];
    }

    /**
     * @param array<string, mixed> $authentication
     */
    #[Test]
    #[DataProvider('authenticationMethods')]
    public function itCreatesEveryAuthenticationMethod(array $authentication, ClientAuthenticationMethod $method): void
    {
        $configuration = ClientConfiguration::fromArray('c', ['issuer' => 'https://op.example', 'client' => ['id' => 'c', 'authentication' => $authentication]]);

        self::assertSame($method, $configuration->authentication->methods()[0]);
    }

    #[Test]
    public function certificateAuthenticationIsConfiguredWithTheMtlsExtension(): void
    {
        $registry = new ExtensionRegistry();
        $registry->register('mtls', static fn(): Mtls => Mtls::withClient(new MockHttpClient()));
        $config = static fn(string $method): array => ['issuer' => 'https://op.example', 'client' => ['id' => 'c', 'authentication' => ['method' => $method]], 'extensions' => ['mtls' => true]];

        self::assertSame(ClientAuthenticationMethod::TlsClientAuth, ClientConfiguration::fromArray('c', $config('tls_client_auth'), extensions: $registry)->authentication->methods()[0]);
        self::assertSame(ClientAuthenticationMethod::SelfSignedTlsClientAuth, ClientConfiguration::fromArray('c', $config('self_signed_tls_client_auth'), extensions: $registry)->authentication->methods()[0]);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function invalidConfigurations(): iterable
    {
        $base = ['issuer' => 'https://op.example', 'client' => ['id' => 'c']];

        yield 'unknown top-level key' => [$base + ['scope' => 'x'], 'unknown keys: scope'];
        yield 'unknown client key' => [['client' => ['id' => 'c', 'secret' => 'x']] + $base, 'unknown keys: client.secret'];
        yield 'unknown authentication key' => [['client' => ['id' => 'c', 'authentication' => ['method' => 'none', 'kid' => 'x']]] + $base, 'client.authentication.kid'];
        yield 'unsupported schema' => [$base + ['schema' => 2], 'schema version 2 is not supported'];
        yield 'invalid discovery' => [$base + ['discovery' => 'webfinger'], '"discovery" must be one of: oauth, openid, auto'];
        yield 'invalid metadata' => [['metadata' => ['issuer' => 'nope'], 'client' => ['id' => 'c']], 'static metadata of the client "c" is invalid'];
        yield 'metadata not an object' => [['metadata' => ['a', 'b'], 'client' => ['id' => 'c']], '"metadata" of the client "c" must be an object'];
        yield 'missing client' => [['issuer' => 'https://op.example'], '"client" of the client "c" must be an object'];
        yield 'non-string issuer' => [['issuer' => 1] + $base, '"issuer" of the client "c" must be a non-empty string'];
        yield 'non-integer cache TTL' => [$base + ['metadata_cache_ttl' => '60'], '"metadata_cache_ttl" of the client "c" must be an integer'];
        yield 'redirect URIs not a list' => [$base + ['redirect_uris' => 'https://rp.example/cb'], '"redirect_uris" of the client "c" must be a list of strings'];
        yield 'unknown profile' => [$base + ['profiles' => ['fapi1']], 'security profile "fapi1" is unknown'];
        yield 'unknown setting' => [$base + ['settings' => ['clock_skew' => 5]], 'setting "clock_skew" is unknown'];
        yield 'invalid setting value' => [$base + ['settings' => ['max_clock_skew' => '5']], 'must be a boolean, an integer or a list of strings'];
        yield 'unknown extension' => [$base + ['extensions' => ['par' => true]], 'extension "par" is unknown'];
        yield 'invalid extension options' => [$base + ['extensions' => ['par' => 'yes']], 'options of the extension "par" must be an object or true'];
        yield 'unknown authentication method' => [['client' => ['id' => 'c', 'authentication' => ['method' => 'client_attestation']]] + $base, '"client_attestation" is not supported'];
        yield 'missing secret' => [['client' => ['id' => 'c', 'authentication' => ['method' => 'client_secret_post']]] + $base, 'requires "secret"'];
        yield 'secret without scheme' => [['client' => ['id' => 'c', 'authentication' => ['method' => 'client_secret_post', 'secret' => 'abc']]] + $base, 'must start with'];
        yield 'missing key' => [['client' => ['id' => 'c', 'authentication' => ['method' => 'private_key_jwt']]] + $base, 'requires "key"'];
        yield 'unknown algorithm' => [['client' => ['id' => 'c', 'authentication' => ['method' => 'private_key_jwt', 'key' => 'env://K', 'algorithm' => 'none']]] + $base, 'algorithm "none" is not supported'];
    }

    /**
     * @param array<string, mixed> $config
     */
    #[Test]
    #[DataProvider('invalidConfigurations')]
    public function invalidConfigurationsAreRejected(array $config, string $message): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage($message);

        ClientConfiguration::fromArray('c', $config);
    }

    #[Test]
    public function extensionOptionsArePassedToTheFactory(): void
    {
        $received = null;
        $extensions = new ExtensionRegistry();
        $extensions->register('ext', static function (array $options) use (&$received): TestExtension {
            $received = $options;

            return new TestExtension('ext');
        });

        ClientConfiguration::fromArray('c', ['issuer' => 'https://op.example', 'client' => ['id' => 'c'], 'extensions' => ['ext' => ['mode' => 'strict']]], null, $extensions);

        self::assertSame(['mode' => 'strict'], $received);
    }

    #[Test]
    public function factoriesMustCreateTheRegisteredExtension(): void
    {
        $extensions = new ExtensionRegistry();
        $extensions->register('ext', static fn(): TestExtension => new TestExtension('other'));

        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('The factory for "ext" created the extension "other"');

        $extensions->create('ext', []);
    }
}
