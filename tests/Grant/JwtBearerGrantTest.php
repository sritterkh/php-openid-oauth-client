<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Grant;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Serialization\CompactJws;
use Sritterkh\Jose\WebToken\WebTokenJwsVerifier;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Grant\JwtBearer\JwtBearerGrant;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

#[CoversClass(JwtBearerGrant::class)]
final class JwtBearerGrantTest extends TestCase
{
    #[Test]
    public function assertionsAreCreatedAndExchanged(): void
    {
        $test = new TestEnvironment();
        $grant = new JwtBearerGrant(TestClients::context($test, TestClients::configuration(['authorization_details_types_supported' => ['payment_initiation']])));
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'k1');

        $assertion = $grant->createAssertion(KeyReference::inline((string) json_encode($key->toArray())), SignatureAlgorithm::ES256, 'client-1', 'alice', ['tenant' => 'a', 'sub' => 'ignored']);
        $claims = new WebTokenJwsVerifier()->verify($assertion, new JwkSet($key->toPublic()), [SignatureAlgorithm::ES256])->claims();
        self::assertSame('client-1', $claims['iss']);
        self::assertSame('alice', $claims['sub'], 'registered claims cannot be overridden');
        self::assertSame(TestClients::ISSUER, $claims['aud']);
        self::assertSame('a', $claims['tenant']);
        self::assertIsInt($claims['exp']);
        self::assertIsInt($claims['iat']);
        self::assertSame(60, $claims['exp'] - $claims['iat']);
        self::assertSame('JWT', CompactJws::fromString($assertion)->header['typ']);

        $test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer']);
        $tokens = $grant->request($assertion, ['api'], AuthorizationDetails::of(['type' => 'payment_initiation']));

        self::assertSame('at', $tokens->accessToken);
        self::assertSame(JwtBearerGrant::GRANT_TYPE, $test->http->lastFormParameters()['grant_type']);
        self::assertSame($assertion, $test->http->lastFormParameters()['assertion']);
        self::assertSame('api', $test->http->lastFormParameters()['scope']);
    }

    #[Test]
    public function lifetimesAreLimited(): void
    {
        $this->expectException(ConfigurationException::class);

        new JwtBearerGrant(TestClients::context(new TestEnvironment()))->createAssertion(KeyReference::inline('{}'), SignatureAlgorithm::ES256, 'c', 's', [], 3600);
    }

    #[Test]
    public function algorithmsMustBeAllowedByTheProfiles(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('not allowed');

        $configuration = TestClients::configuration([], static function (ClientConfigurationBuilder $builder): void {
            $builder->setting(Setting::ClientAssertionSigningAlgorithms, ['ES256']);
        });

        new JwtBearerGrant(TestClients::context(new TestEnvironment(), $configuration))->createAssertion(KeyReference::inline('{}'), SignatureAlgorithm::PS256, 'c', 's');
    }

    #[Test]
    public function keysMustFitTheAlgorithm(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256);

        $this->expectException(ConfigurationException::class);

        new JwtBearerGrant(TestClients::context(new TestEnvironment()))->createAssertion(KeyReference::inline((string) json_encode($key->toPublic()->toArray())), SignatureAlgorithm::ES256, 'c', 's');
    }
}
