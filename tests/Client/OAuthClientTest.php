<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Client;

use Nyholm\Psr7\Request;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Client\OAuthClient;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Metadata\StaticMetadataResolver;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;
use Sritterkh\OAuth\Token\TokenSet;

#[CoversClass(OAuthClient::class)]
final class OAuthClientTest extends TestCase
{
    #[Test]
    public function itProvidesAllCapabilities(): void
    {
        $configuration = TestClients::configuration();
        $test = new TestEnvironment();
        $client = OAuthClient::create($configuration, $test->environment);

        self::assertSame($configuration, $client->configuration());
        self::assertSame(TestClients::ISSUER, $client->metadata()->issuer);
        self::assertStringStartsWith(TestClients::ISSUER . '/authorize?', $client->authorizationCode()->start()->url);
        self::assertSame('Bearer at', $client->bearer()->authorize(new Request('GET', 'https://api.example'), new TokenSet('at', 'Bearer'))->getHeaderLine('Authorization'));

        $test->http->queueResponse(200, ['access_token' => 'at2', 'token_type' => 'Bearer'])
            ->queueResponse(200, '')
            ->queueResponse(200, ['active' => false]);
        self::assertSame('at2', $client->refreshTokens()->refreshToken('rt')->accessToken);
        $client->revocation()->revoke('rt');
        self::assertFalse($client->introspection()->introspect('at2')->active);
        self::assertCount(3, $test->http->requests);

        self::assertInstanceOf(\Sritterkh\OAuth\Grant\ClientCredentialsGrant::class, $client->clientCredentials());
        self::assertInstanceOf(\Sritterkh\OAuth\Grant\DeviceAuthorization\DeviceAuthorizationFlow::class, $client->deviceAuthorization());
        self::assertInstanceOf(\Sritterkh\OAuth\Grant\TokenExchange\TokenExchangeGrant::class, $client->tokenExchange());
        self::assertInstanceOf(\Sritterkh\OAuth\Grant\JwtBearer\JwtBearerGrant::class, $client->jwtBearer());
    }

    #[Test]
    public function aCustomMetadataResolverCanBeInjected(): void
    {
        $resolver = new StaticMetadataResolver(AuthorizationServerMetadata::fromArray(TestClients::metadataArray(['token_endpoint' => TestClients::ISSUER . '/custom-token'])));

        $client = OAuthClient::create(TestClients::configuration(), new TestEnvironment()->environment, $resolver);

        self::assertSame(TestClients::ISSUER . '/custom-token', $client->metadata()->tokenEndpoint());
    }

    #[Test]
    public function independentClientsCoexist(): void
    {
        $environment = new TestEnvironment()->environment;
        $frontend = OAuthClient::create(TestClients::configuration(), $environment);
        $backend = OAuthClient::create(TestClients::configuration(['issuer' => 'https://other.example', 'authorization_endpoint' => 'https://other.example/auth']), $environment);

        self::assertStringStartsWith(TestClients::ISSUER, $frontend->authorizationCode()->start()->url);
        self::assertStringStartsWith('https://other.example/auth', $backend->authorizationCode()->start()->url);
    }
}
