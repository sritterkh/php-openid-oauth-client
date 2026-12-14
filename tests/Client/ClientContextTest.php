<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Tests\Client;

use Authwerk\OAuth\Client\ClientConfiguration;
use Authwerk\OAuth\Client\ClientConfigurationBuilder;
use Authwerk\OAuth\Client\ClientContext;
use Authwerk\OAuth\ClientAuth\NoClientAuthentication;
use Authwerk\OAuth\Exception\ProviderIncompatibleException;
use Authwerk\OAuth\Http\FormRequest;
use Authwerk\OAuth\Metadata\DiscoveryMetadataResolver;
use Authwerk\OAuth\Metadata\StaticMetadataResolver;
use Authwerk\OAuth\Profile\Constraint\ServerMustAdvertisePkce;
use Authwerk\OAuth\Profile\Profiles;
use Authwerk\OAuth\Profile\Setting;
use Authwerk\OAuth\Profile\Violation;
use Authwerk\OAuth\Tests\Fixtures\TestClients;
use Authwerk\OAuth\Tests\Fixtures\TestEnvironment;
use Authwerk\OAuth\Tests\Fixtures\TestExtension;
use Closure;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(ClientContext::class)]
#[CoversClass(ServerMustAdvertisePkce::class)]
final class ClientContextTest extends TestCase
{
    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
    }

    #[Test]
    public function staticMetadataIsUsedWhenConfigured(): void
    {
        $context = TestClients::context($this->test);

        self::assertInstanceOf(StaticMetadataResolver::class, $context->metadataResolver);
        self::assertSame(TestClients::ISSUER . '/token', $context->metadata()->tokenEndpoint());
        self::assertSame($context->pipeline(), $context->pipeline());
    }

    #[Test]
    public function metadataIsDiscoveredOtherwiseAndCheckedOnce(): void
    {
        $configuration = ClientConfiguration::builder('d')->issuer(TestClients::ISSUER)->clientId('c')->build();
        $this->test->http->queueResponse(200, TestClients::metadataArray());
        $context = new ClientContext($configuration, $this->test->environment);

        self::assertInstanceOf(DiscoveryMetadataResolver::class, $context->metadataResolver);
        self::assertSame($context->metadata(), $context->metadata());
        self::assertCount(1, $this->test->http->requests);
    }

    #[Test]
    public function requestsAreAuthenticatedWithTheConfiguredMethod(): void
    {
        $request = TestClients::context($this->test)->authenticate(new FormRequest(TestClients::ISSUER . '/token', []));

        self::assertSame('Basic ' . base64_encode(TestClients::CLIENT_ID . ':' . TestClients::SECRET), $request->headers['Authorization']);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, (Closure(ClientConfigurationBuilder): mixed)|null, string}>
     */
    public static function incompatibleServers(): iterable
    {
        yield 'token endpoint without TLS' => [['token_endpoint' => 'http://op.example/token'], null, 'The token endpoint "http://op.example/token" must use https.'];
        yield 'authentication method unsupported' => [['token_endpoint_auth_methods_supported' => ['private_key_jwt']], null, 'does not support the client authentication method "client_secret_basic"'];
        yield 'only plain PKCE' => [['code_challenge_methods_supported' => ['plain']], null, 'PKCE is required, but the server supports none of the allowed methods (S256).'];
        yield 'issuer parameter required' => [[], static fn(ClientConfigurationBuilder $b) => $b->setting(Setting::RequireIssuerParameter, true), 'must include "iss" in authorization responses'];
        yield 'extension needs more' => [[], static fn(ClientConfigurationBuilder $b) => $b->enable(new TestExtension('ext', [], ['No PAR endpoint.'])), 'No PAR endpoint.'];
        yield 'OAuth 2.1 without advertised PKCE' => [['code_challenge_methods_supported' => null], static fn(ClientConfigurationBuilder $b) => $b->profile(Profiles::oauth21()), 'must advertise PKCE with S256'];
    }

    /**
     * @param array<string, mixed>                              $metadata
     * @param (Closure(ClientConfigurationBuilder): mixed)|null $customize
     */
    #[Test]
    #[DataProvider('incompatibleServers')]
    public function incompatibleServersAreRejected(array $metadata, ?Closure $customize, string $message): void
    {
        $context = TestClients::context($this->test, TestClients::configuration($metadata, $customize));

        try {
            $context->metadata();
            self::fail('Expected an exception.');
        } catch (ProviderIncompatibleException $e) {
            self::assertSame(TestClients::ISSUER, $e->issuer);
            self::assertStringContainsString($message, implode("\n", array_map(static fn(Violation $v): string => $v->message, $e->violations)));
        }
    }

    #[Test]
    public function compatibleServersPass(): void
    {
        $publicClient = TestClients::configuration(
            ['token_endpoint_auth_methods_supported' => ['private_key_jwt'], 'code_challenge_methods_supported' => null],
            static fn(ClientConfigurationBuilder $b) => $b->clientAuthentication(new NoClientAuthentication())->setting(Setting::RequireIssuerParameter, false),
        );

        self::assertSame(TestClients::ISSUER, TestClients::context($this->test, $publicClient)->metadata()->issuer);
    }
}
