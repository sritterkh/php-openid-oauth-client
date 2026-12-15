<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Grant;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\ClientAuth\NoClientAuthentication;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Grant\ClientCredentialsGrant;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

#[CoversClass(ClientCredentialsGrant::class)]
final class ClientCredentialsGrantTest extends TestCase
{
    private TestEnvironment $test;
    private ClientCredentialsGrant $grant;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
        $this->grant = new ClientCredentialsGrant(TestClients::context($this->test));
    }

    #[Test]
    public function tokensAreRequestedWithClientAuthentication(): void
    {
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer', 'expires_in' => 300]);

        $tokens = $this->grant->request(['reports'], null, ['resource' => 'https://api.example']);

        self::assertSame('at', $tokens->accessToken);
        self::assertSame(['reports'], $tokens->scopes);
        self::assertSame(['grant_type' => 'client_credentials', 'resource' => 'https://api.example', 'scope' => 'reports'], $this->test->http->lastFormParameters());
        self::assertStringStartsWith('Basic ', $this->test->http->lastRequest()->getHeaderLine('Authorization'));
    }

    #[Test]
    public function authorizationDetailsAreSentAndReturned(): void
    {
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer', 'authorization_details' => [['type' => 'account_information', 'actions' => ['read']]]]);

        $tokens = $this->grant->request([], AuthorizationDetails::of(['type' => 'account_information']));

        self::assertSame('[{"type":"account_information"}]', $this->test->http->lastFormParameters()['authorization_details']);
        self::assertSame([['type' => 'account_information', 'actions' => ['read']]], $tokens->authorizationDetails()?->details);
    }

    #[Test]
    public function cachedTokensAreReusedUntilShortlyBeforeTheyExpire(): void
    {
        $this->test->http->queueResponse(200, ['access_token' => 'at1', 'token_type' => 'Bearer', 'expires_in' => 300]);
        $this->test->http->queueResponse(200, ['access_token' => 'at2', 'token_type' => 'Bearer', 'expires_in' => 300]);

        self::assertSame('at1', $this->grant->token()->accessToken);
        $this->test->clock->advance('+260 seconds');
        self::assertSame('at1', $this->grant->token()->accessToken);
        self::assertSame('at2', $this->grant->token(['other'])->accessToken, 'other scopes, other token');
        self::assertFalse($this->test->http->hasPendingResponses());
    }

    #[Test]
    public function expiringCachedTokensAreRenewed(): void
    {
        $this->test->http->queueResponse(200, ['access_token' => 'at1', 'token_type' => 'Bearer', 'expires_in' => 300]);
        $this->test->http->queueResponse(200, ['access_token' => 'at2', 'token_type' => 'Bearer']);
        $this->test->http->queueResponse(200, ['access_token' => 'at3', 'token_type' => 'Bearer']);

        $this->grant->token();
        $this->test->clock->advance('+275 seconds');
        self::assertSame('at2', $this->grant->token()->accessToken);
        self::assertSame('at3', $this->grant->token()->accessToken, 'tokens without expiry are not cached');
    }

    #[Test]
    public function unreadableCacheEntriesAreIgnored(): void
    {
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer', 'expires_in' => 300]);
        $this->grant->token();
        foreach (array_keys($this->test->cache->values) as $key) {
            $this->test->cache->set($key, ['broken' => true]);
        }
        $this->test->http->queueResponse(200, ['access_token' => 'fresh', 'token_type' => 'Bearer']);

        self::assertSame('fresh', $this->grant->token()->accessToken);
    }

    #[Test]
    public function publicClientsCannotUseTheGrant(): void
    {
        $configuration = TestClients::configuration(['token_endpoint_auth_methods_supported' => ['none']], static function (ClientConfigurationBuilder $builder): void {
            $builder->clientAuthentication(new NoClientAuthentication());
        });

        $this->expectException(ConfigurationException::class);

        new ClientCredentialsGrant(TestClients::context($this->test, $configuration))->request();
    }
}
