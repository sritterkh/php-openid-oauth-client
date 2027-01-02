<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Client;

use Closure;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\ClientAuth\NoClientAuthentication;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Metadata\DiscoveryMetadataResolver;
use Sritterkh\OAuth\Metadata\StaticMetadataResolver;
use Sritterkh\OAuth\Profile\Constraint\ServerMustAdvertisePkce;
use Sritterkh\OAuth\Profile\Profiles;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;
use Sritterkh\OAuth\Tests\Fixtures\TestExtension;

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
        yield 'authentication method unsupported' => [['token_endpoint_auth_methods_supported' => ['private_key_jwt']], null, 'No client authentication method is supported'];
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
            self::assertStringContainsString($message, implode("\n", \array_map(static fn(Violation $v): string => $v->message, $e->violations)));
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
