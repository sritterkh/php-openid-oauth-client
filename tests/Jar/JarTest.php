<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Jar;

use Closure;
use DateTimeImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\WebToken\WebTokenJwsVerifier;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\ClientAuth\NoClientAuthentication;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Extension\ExtensionRegistry;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationCodeFlow;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationRequest;
use Sritterkh\OAuth\Jar\CacheRequestObjectPublisher;
use Sritterkh\OAuth\Jar\Jar;
use Sritterkh\OAuth\Jar\RequestObjectPublisher;
use Sritterkh\OAuth\Jar\RequestObjectSigner;
use Sritterkh\OAuth\Jar\RequestObjectTransport;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

/**
 * RFC 9101 (JWT-secured authorization requests).
 */
#[CoversClass(Jar::class)]
#[CoversClass(RequestObjectSigner::class)]
#[CoversClass(RequestObjectTransport::class)]
#[CoversClass(CacheRequestObjectPublisher::class)]
final class JarTest extends TestCase
{
    private const LONG_SECRET = 'a-client-secret-with-at-least-256-bits-of-key-material';

    private TestEnvironment $test;
    private Jwk $key;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
        $this->key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'client-key');
    }

    /**
     * RFC 9101, sections 4 and 5.1; OpenID Connect Core 1.0, section 6.1 for the duplicated parameters.
     */
    #[Test]
    public function theRequestIsSignedWithTheClientKeyAndPassedByValue(): void
    {
        $redirect = $this->flow(Jar::byValue())->start(new AuthorizationRequest()->withParameter('login_hint', 'alice'));

        $query = self::query($redirect->url);
        self::assertSame(['client_id', 'request', 'response_type', 'scope'], array_keys($query));
        self::assertSame('code', $query['response_type']);

        [$header, $claims] = $this->verify($query['request']);
        self::assertSame(['ES256', 'oauth-authz-req+jwt', 'client-key'], [$header['alg'], $header['typ'], $header['kid'] ?? null]);
        self::assertSame(TestClients::CLIENT_ID, $claims['iss']);
        self::assertSame(TestClients::ISSUER, $claims['aud']);
        self::assertSame(TestClients::CLIENT_ID, $claims['client_id']);
        self::assertSame(TestClients::REDIRECT_URI, $claims['redirect_uri']);
        self::assertSame($redirect->transaction->state, $claims['state']);
        self::assertSame('S256', $claims['code_challenge_method']);
        self::assertSame('alice', $claims['login_hint']);
        self::assertIsInt($claims['exp']);
        self::assertIsInt($claims['iat']);
        self::assertSame(RequestObjectSigner::LIFETIME, $claims['exp'] - $claims['iat']);
        self::assertSame($claims['iat'], $claims['nbf']);
        self::assertIsString($claims['jti']);
        self::assertSame([], $this->test->http->requests);
    }

    /**
     * OpenID Connect Core 1.0, section 6.1; RFC 9396, section 6.
     */
    #[Test]
    public function jsonValuedParametersAreMembersOfTheRequestObject(): void
    {
        $redirect = $this->flow(Jar::byValue())->start(new AuthorizationRequest()
            ->withParameter('claims', '{"userinfo":{"email":null}}')
            ->withParameter('authorization_details', '[{"type":"payment_initiation"}]')
            ->withParameter('max_age', '300'));

        [, $claims] = $this->verify(self::query($redirect->url)['request']);
        self::assertSame(['userinfo' => ['email' => null]], $claims['claims']);
        self::assertSame([['type' => 'payment_initiation']], $claims['authorization_details']);
        self::assertSame(300, $claims['max_age']);
    }

    /**
     * RFC 9126, section 3: with PAR, the request object is pushed and the browser carries only the reference.
     */
    #[Test]
    public function withParTheRequestObjectIsPushed(): void
    {
        $this->test->http->queueResponse(201, ['request_uri' => 'urn:ietf:params:oauth:request_uri:abc', 'expires_in' => 60]);

        $redirect = $this->flow(Jar::byValue(), ['pushed_authorization_request_endpoint' => TestClients::ISSUER . '/par'])->start();

        $pushed = $this->test->http->lastFormParameters();
        self::assertSame(['client_id', 'request', 'client_assertion_type', 'client_assertion'], array_keys($pushed));
        self::assertSame('code', $this->verify($pushed['request'])[1]['response_type']);
        self::assertSame(['client_id', 'request_uri'], array_keys(self::query($redirect->url)));
    }

    /**
     * RFC 9101, section 5.2.
     */
    #[Test]
    public function requestObjectsCanBePassedByReference(): void
    {
        $publisher = new CacheRequestObjectPublisher($this->test->cache, 'https://rp.example/request-objects/', $this->test->clock);

        $redirect = $this->flow(Jar::byReference($publisher))->start();

        $query = self::query($redirect->url);
        self::assertSame(['client_id', 'request_uri', 'response_type', 'scope'], array_keys($query));
        self::assertStringStartsWith('https://rp.example/request-objects/', $query['request_uri']);
        $requestObject = $publisher->find(substr($query['request_uri'], \strlen('https://rp.example/request-objects/')));
        self::assertNotNull($requestObject);
        self::assertSame(TestClients::CLIENT_ID, $this->verify($requestObject)[1]['iss']);
        self::assertNull($publisher->find('unknown'));
        self::assertNull($publisher->find(str_repeat('a', 43)));
    }

    #[Test]
    public function publishedUrisMustUseHttps(): void
    {
        $publisher = new class implements RequestObjectPublisher {
            public function publish(string $requestObject, DateTimeImmutable $expiresAt): string
            {
                return 'http://rp.example/request-object';
            }
        };

        $this->expectException(InvalidResponseException::class);

        $this->flow(Jar::byReference($publisher))->start();
    }

    /**
     * RFC 9101, section 10.1: without a key, the client secret signs (HMAC).
     */
    #[Test]
    public function withoutKeyTheSecretSigns(): void
    {
        $redirect = $this->flow(Jar::byValue(), authentication: new AutomaticClientAuthentication(SecretReference::plain(self::LONG_SECRET)))->start();

        $request = self::query($redirect->url)['request'];
        $secret = new JwkSet(Jwk::fromArray(['kty' => 'oct', 'k' => Base64Url::encode(self::LONG_SECRET)]));
        $verified = new WebTokenJwsVerifier()->verify($request, $secret, [SignatureAlgorithm::HS256, SignatureAlgorithm::HS384, SignatureAlgorithm::HS512]);
        self::assertSame(TestClients::CLIENT_ID, $verified->claims()['iss'] ?? null);
    }

    #[Test]
    public function aShortSecretCannotSign(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('No request object algorithm');

        $this->flow(Jar::byValue(), authentication: new AutomaticClientAuthentication(SecretReference::plain('short')))->start();
    }

    #[Test]
    public function theServerRestrictsTheAlgorithm(): void
    {
        $rsa = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::PS256, 'rsa');
        $keys = KeyReference::inline((string) json_encode(['keys' => [$this->key->toArray(), $rsa->toArray()]]));

        $redirect = $this->flow(Jar::byValue(), ['request_object_signing_alg_values_supported' => ['PS256']], new AutomaticClientAuthentication(null, $keys))->start();

        self::assertSame('PS256', self::header(self::query($redirect->url)['request'])['alg']);
    }

    #[Test]
    public function aKeyUnfitForTheServerAlgorithmsIsReported(): void
    {
        $this->expectException(ProviderIncompatibleException::class);

        $this->flow(Jar::byValue(), ['request_object_signing_alg_values_supported' => ['PS256']])->start();
    }

    #[Test]
    public function aServerWithoutCommonAlgorithmIsIncompatible(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('none of the request object algorithms');

        $this->flow(Jar::byValue(), ['request_object_signing_alg_values_supported' => ['HS256']])->start();
    }

    #[Test]
    public function aFixedAlgorithmIsUsed(): void
    {
        $rsa = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::RS256, 'rsa');

        $redirect = $this->flow(Jar::byValue(KeyReference::inline((string) json_encode($rsa->toArray())), SignatureAlgorithm::RS256))->start();

        self::assertSame(['RS256', 'rsa'], [self::header(self::query($redirect->url)['request'])['alg'], self::header(self::query($redirect->url)['request'])['kid'] ?? null]);
    }

    #[Test]
    public function aFixedAlgorithmMustBeAllowedByTheProfiles(): void
    {
        $this->expectException(ProfileViolationException::class);
        $this->expectExceptionMessage('request object algorithm "RS256" is not allowed');

        $this->configuration(Jar::byValue(algorithm: SignatureAlgorithm::RS256), customize: static fn(ClientConfigurationBuilder $b) => $b->setting(Setting::RequestObjectSigningAlgorithms, ['ES256']));
    }

    #[Test]
    public function signingNeedsCredentials(): void
    {
        $this->expectException(ProfileViolationException::class);
        $this->expectExceptionMessage('need a key or a client secret');

        $this->configuration(Jar::byValue(), authentication: new NoClientAuthentication());
    }

    /**
     * OpenID Connect Core 1.0, section 6.1: "none" only on explicit request.
     */
    #[Test]
    public function unsignedRequestObjectsAreAnExplicitChoice(): void
    {
        $redirect = $this->flow(Jar::unsigned(), ['request_object_signing_alg_values_supported' => ['none', 'RS256']], new NoClientAuthentication())->start();

        $request = self::query($redirect->url)['request'];
        self::assertStringEndsWith('.', $request);
        self::assertSame(['alg' => 'none', 'typ' => 'oauth-authz-req+jwt'], self::header($request));
    }

    #[Test]
    public function unsignedRequestObjectsNeedTheServerToAcceptThem(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('does not accept unsigned request objects');

        $this->flow(Jar::unsigned(), ['request_object_signing_alg_values_supported' => ['RS256']])->start();
    }

    #[Test]
    public function serversRejectingRequestParametersAreIncompatible(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('"request_parameter_supported": false');

        $this->flow(Jar::byValue(), ['request_parameter_supported' => false])->start();
    }

    #[Test]
    public function serversRejectingRequestUrisAreIncompatible(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('"request_uri_parameter_supported": false');

        $publisher = new CacheRequestObjectPublisher($this->test->cache, 'https://rp.example/r/', $this->test->clock);
        $this->flow(Jar::byReference($publisher), ['request_uri_parameter_supported' => false])->start();
    }

    /**
     * RFC 9101, section 10.5.
     */
    #[Test]
    public function serversRequiringSignedRequestObjectsNeedJar(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('enable the "jar" extension');

        new AuthorizationCodeFlow(TestClients::context($this->test, TestClients::configuration(['require_signed_request_object' => true])))->start();
    }

    #[Test]
    public function theArrayConfigurationEnablesJar(): void
    {
        $jar = new ExtensionRegistry()->create('jar', ['algorithm' => 'PS256', 'key' => 'env://CLIENT_KEY']);

        self::assertInstanceOf(Jar::class, $jar);
        self::assertSame(SignatureAlgorithm::PS256, $jar->algorithm);
        self::assertNotNull($jar->key);
        self::assertNull(Jar::fromArray([])->algorithm);
        self::assertNotNull(Jar::fromArray(['key' => 'file:///k.pem', 'key_passphrase' => 'env://P'])->key?->passphrase);
    }

    #[Test]
    public function brokenKeysAreConfigurationErrors(): void
    {
        $this->expectException(ConfigurationException::class);

        $this->flow(Jar::byValue(KeyReference::inline('{"kty":"EC"}')))->start();
    }

    /**
     * @param array<string, mixed>                              $metadata
     * @param (Closure(ClientConfigurationBuilder): mixed)|null $customize
     */
    private function flow(Jar $jar, array $metadata = [], ?object $authentication = null, ?Closure $customize = null): AuthorizationCodeFlow
    {
        return new AuthorizationCodeFlow(TestClients::context($this->test, $this->configuration($jar, $metadata, $authentication, $customize)));
    }

    /**
     * @param array<string, mixed>                              $metadata
     * @param (Closure(ClientConfigurationBuilder): mixed)|null $customize
     */
    private function configuration(Jar $jar, array $metadata = [], ?object $authentication = null, ?Closure $customize = null): ClientConfiguration
    {
        $authentication ??= new AutomaticClientAuthentication(null, KeyReference::inline((string) json_encode($this->key->toArray())));

        return TestClients::configuration($metadata, static function (ClientConfigurationBuilder $builder) use ($jar, $authentication, $customize): void {
            \assert($authentication instanceof \Sritterkh\OAuth\ClientAuth\ClientAuthentication);
            $builder->clientAuthentication($authentication)->enable($jar);
            if ($customize !== null) {
                $customize($builder);
            }
        });
    }

    /**
     * @return array{array<string, mixed>, array<string, mixed>}
     */
    private function verify(string $requestObject): array
    {
        $verified = new WebTokenJwsVerifier()->verify($requestObject, new JwkSet($this->key)->toPublic(), [SignatureAlgorithm::ES256]);

        return [self::header($requestObject), $verified->claims()];
    }

    /**
     * @return array<string, mixed>
     */
    private static function header(string $token): array
    {
        /** @var array<string, mixed> */
        return json_decode(Base64Url::decode(explode('.', $token)[0]), true, flags: \JSON_THROW_ON_ERROR);
    }

    /**
     * @return array<string, string>
     */
    private static function query(string $url): array
    {
        parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);

        /** @var array<string, string> $query */
        return $query;
    }
}
