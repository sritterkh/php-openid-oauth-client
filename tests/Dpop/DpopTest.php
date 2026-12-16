<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Dpop;

use Closure;
use InvalidArgumentException;
use Nyholm\Psr7\Request;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\Jose\WebToken\WebTokenJwsVerifier;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Dpop\Dpop;
use Sritterkh\OAuth\Dpop\DpopBinding;
use Sritterkh\OAuth\Dpop\DpopProofs;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\OAuthErrorException;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Extension\ExtensionRegistry;
use Sritterkh\OAuth\Grant\AuthorizationCode\ArrayTransactionStore;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationCodeFlow;
use Sritterkh\OAuth\Grant\ClientCredentialsGrant;
use Sritterkh\OAuth\Grant\RefreshTokenGrant;
use Sritterkh\OAuth\Grant\TokenEndpoint;
use Sritterkh\OAuth\Pipeline\Pipeline;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Resource\ResourceClient;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;
use Sritterkh\OAuth\Token\TokenSet;

/**
 * RFC 9449 (DPoP).
 */
#[CoversClass(Dpop::class)]
#[CoversClass(DpopBinding::class)]
#[CoversClass(DpopProofs::class)]
#[CoversClass(ResourceClient::class)]
#[CoversClass(TokenEndpoint::class)]
#[CoversClass(TokenSet::class)]
#[CoversClass(Pipeline::class)]
final class DpopTest extends TestCase
{
    private const TOKEN_ENDPOINT = TestClients::ISSUER . '/token';

    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
    }

    /**
     * Sections 4.2, 5 and 10: the code is bound to the key ("dpop_jkt"), the token request carries a proof with
     * the same key, and the token set keeps the key.
     */
    #[Test]
    public function theAuthorizationCodeAndTheTokensAreBoundToANewKey(): void
    {
        $context = $this->context();
        $flow = new AuthorizationCodeFlow($context);
        $session = [];
        $redirect = $flow->start();
        new ArrayTransactionStore($session)->save($redirect->transaction);
        parse_str((string) parse_url($redirect->url, \PHP_URL_QUERY), $query);
        self::assertIsString($query['dpop_jkt'] ?? null);

        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'DPoP', 'refresh_token' => 'rt', 'expires_in' => 300], ['DPoP-Nonce' => 'n-1']);
        $tokens = $flow->complete(new ServerRequest('GET', TestClients::REDIRECT_URI . '?code=c&state=' . $redirect->transaction->state)->withQueryParams(['code' => 'c', 'state' => $redirect->transaction->state]), new ArrayTransactionStore($session))->tokens;

        [$header, $claims] = self::proof($this->test->http->lastRequest());
        self::assertSame('dpop+jwt', $header['typ']);
        self::assertSame('ES256', $header['alg']);
        self::assertIsArray($header['jwk']);
        self::assertArrayNotHasKey('d', $header['jwk']);
        self::assertSame(['POST', self::TOKEN_ENDPOINT], [$claims['htm'], $claims['htu']]);
        self::assertSame($this->test->clock->now()->getTimestamp(), $claims['iat']);
        self::assertArrayNotHasKey('nonce', $claims);
        /** @var array<string, mixed> $jwk */
        $jwk = $header['jwk'];
        self::assertSame($query['dpop_jkt'], Jwk::fromArray($jwk)->thumbprint());

        self::assertTrue($tokens->isDpop());
        self::assertNotNull($tokens->proofKey);
        self::assertSame($query['dpop_jkt'], $tokens->proofKey->thumbprint());
        self::assertTrue($tokens->proofKey->isPrivate());

        // The nonce of the response is used from now on (section 8.2).
        $this->test->http->queueResponse(200, ['access_token' => 'at-2', 'token_type' => 'DPoP']);
        $refreshed = new RefreshTokenGrant($context)->refresh($tokens);
        $refreshClaims = self::proof($this->test->http->lastRequest())[1];
        self::assertSame('n-1', $refreshClaims['nonce']);
        self::assertSame($tokens->proofKey->thumbprint(), $refreshed->proofKey?->thumbprint(), 'the refresh keeps the key');
        self::assertNotSame($claims['jti'], $refreshClaims['jti']);
    }

    /**
     * Section 8: "use_dpop_nonce" with a DPoP-Nonce header makes the client repeat the request once.
     */
    #[Test]
    public function aNonceRequestedByTheServerIsUsedForASecondAttempt(): void
    {
        $this->test->http
            ->queueResponse(400, ['error' => 'use_dpop_nonce'], ['DPoP-Nonce' => 'server-nonce'])
            ->queueResponse(200, ['access_token' => 'at', 'token_type' => 'DPoP']);

        $tokens = new ClientCredentialsGrant($this->context())->request();

        self::assertCount(2, $this->test->http->requests);
        self::assertSame('server-nonce', self::proof($this->test->http->lastRequest())[1]['nonce']);
        self::assertTrue($tokens->isDpop());
        self::assertNotNull($tokens->proofKey, 'client credentials get a new key');
    }

    #[Test]
    public function aSecondNonceErrorIsReported(): void
    {
        $this->test->http
            ->queueResponse(400, ['error' => 'use_dpop_nonce'], ['DPoP-Nonce' => 'n-1'])
            ->queueResponse(400, ['error' => 'use_dpop_nonce'], ['DPoP-Nonce' => 'n-2']);

        $this->expectException(OAuthErrorException::class);
        $this->expectExceptionMessage('use_dpop_nonce');

        new ClientCredentialsGrant($this->context())->request();
    }

    #[Test]
    public function aNonceErrorWithoutNonceIsNotRepeated(): void
    {
        $this->test->http->queueResponse(400, ['error' => 'use_dpop_nonce']);

        try {
            new ClientCredentialsGrant($this->context())->request();
            self::fail('The error must be reported.');
        } catch (OAuthErrorException) {
            self::assertCount(1, $this->test->http->requests);
        }
    }

    /**
     * Section 5: a bearer token response to a DPoP request is not what the client asked for.
     */
    #[Test]
    public function unboundTokensAreRejected(): void
    {
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer']);

        $this->expectException(InvalidResponseException::class);
        $this->expectExceptionMessage('DPoP-bound tokens are required');

        new ClientCredentialsGrant($this->context())->request();
    }

    #[Test]
    public function optionalDpopAcceptsBearerTokens(): void
    {
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer']);

        $tokens = new ClientCredentialsGrant($this->context(Dpop::optional()))->request();

        self::assertTrue($tokens->isBearer());
        self::assertNull($tokens->proofKey);
    }

    #[Test]
    public function aConfiguredKeyIsUsed(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::PS256, 'dpop-key');
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'DPoP']);

        $context = $this->context(Dpop::withKey(KeyReference::inline((string) json_encode($key->toArray()))));
        $redirect = new AuthorizationCodeFlow($context)->start();
        $tokens = new ClientCredentialsGrant($context)->request();

        parse_str((string) parse_url($redirect->url, \PHP_URL_QUERY), $query);
        self::assertSame($key->thumbprint(), $query['dpop_jkt'] ?? null);
        self::assertNull($redirect->transaction->string(DpopBinding::TRANSACTION_KEY), 'a configured key is not stored in the transaction');
        self::assertSame('PS256', self::proof($this->test->http->lastRequest())[0]['alg']);
        self::assertSame($key->thumbprint(), $tokens->proofKey?->thumbprint());
    }

    #[Test]
    public function theAlgorithmIsNegotiatedWithTheServer(): void
    {
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'DPoP']);

        new ClientCredentialsGrant($this->context(metadata: ['dpop_signing_alg_values_supported' => ['RS256', 'EdDSA']]))->request();

        self::assertSame('EdDSA', self::proof($this->test->http->lastRequest())[0]['alg']);
    }

    #[Test]
    public function serversWithoutCommonAlgorithmAreIncompatible(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('none of the allowed DPoP algorithms');

        new ClientCredentialsGrant($this->context(Dpop::create(SignatureAlgorithm::ES256), ['dpop_signing_alg_values_supported' => ['RS256']]))->request();
    }

    #[Test]
    public function aConfiguredKeyUnfitForTheServerIsReported(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256);

        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('No DPoP algorithm');

        new ClientCredentialsGrant($this->context(Dpop::withKey(KeyReference::inline((string) json_encode($key->toArray()))), ['dpop_signing_alg_values_supported' => ['RS256']]))->request();
    }

    #[Test]
    public function symmetricAlgorithmsAreRejected(): void
    {
        $this->expectException(ProfileViolationException::class);
        $this->expectExceptionMessage('asymmetric algorithm');

        $this->context(Dpop::create(SignatureAlgorithm::HS256));
    }

    #[Test]
    public function theAlgorithmMustBeAllowedByTheProfiles(): void
    {
        $this->expectException(ProfileViolationException::class);
        $this->expectExceptionMessage('DPoP algorithm "PS256" is not allowed');

        $this->context(Dpop::create(SignatureAlgorithm::PS256), customize: static fn(ClientConfigurationBuilder $b) => $b->setting(Setting::DpopSigningAlgorithms, ['ES256']));
    }

    /**
     * Section 7: "Authorization: DPoP" with a proof containing "ath"; section 9: resource server nonces.
     */
    #[Test]
    public function resourceRequestsCarryTokenAndProof(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256);
        $tokens = new TokenSet('access-token', 'DPoP', proofKey: Jwk::fromArray(['alg' => 'ES256'] + $key->toArray()));
        $this->test->http
            ->queueResponse(401, '', ['WWW-Authenticate' => 'DPoP error="use_dpop_nonce", error_description="nonce required"', 'DPoP-Nonce' => 'rs-nonce'])
            ->queueResponse(200, ['orders' => []]);

        $response = new ResourceClient($this->context())->send(new Request('GET', 'https://api.example/orders?page=2#top'), $tokens);

        self::assertSame(200, $response->getStatusCode());
        self::assertCount(2, $this->test->http->requests);
        $request = $this->test->http->lastRequest();
        self::assertSame('DPoP access-token', $request->getHeaderLine('Authorization'));
        [$header, $claims] = self::proof($request, $key);
        self::assertSame('ES256', $header['alg']);
        self::assertSame(['GET', 'https://api.example/orders', 'rs-nonce'], [$claims['htm'], $claims['htu'], $claims['nonce']]);
        self::assertSame(Base64Url::encode(hash('sha256', 'access-token', true)), $claims['ath']);
    }

    #[Test]
    public function otherResourceErrorsAreReturned(): void
    {
        $tokens = new TokenSet('access-token', 'DPoP', proofKey: new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256));
        $this->test->http->queueResponse(401, '', ['WWW-Authenticate' => 'DPoP error="invalid_token"']);

        self::assertSame(401, new ResourceClient($this->context())->send(new Request('GET', 'https://api.example/orders'), $tokens)->getStatusCode());
        self::assertCount(1, $this->test->http->requests);
    }

    #[Test]
    public function bearerTokensStayBearerTokens(): void
    {
        $this->test->http->queueResponse(200, []);

        new ResourceClient($this->context())->send(new Request('GET', 'https://api.example/orders'), new TokenSet('at', 'Bearer'));

        self::assertSame('Bearer at', $this->test->http->lastRequest()->getHeaderLine('Authorization'));
        self::assertFalse($this->test->http->lastRequest()->hasHeader('DPoP'));
    }

    #[Test]
    public function dpopTokensNeedTheirKey(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ResourceClient($this->context())->authorize(new Request('GET', 'https://api.example/'), new TokenSet('at', 'DPoP'));
    }

    #[Test]
    public function invalidAccessTokensAreRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ResourceClient($this->context())->authorize(new Request('GET', 'https://api.example/'), new TokenSet("a\nb", 'DPoP', proofKey: new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256)));
    }

    #[Test]
    public function tokenSetsKeepTheirKeyWhenSerialised(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256);
        $tokens = new TokenSet('at', 'DPoP', proofKey: $key);

        $serialised = json_decode((string) json_encode($tokens->toArray()), true);
        self::assertIsArray($serialised);
        $restored = TokenSet::fromArray($serialised);

        self::assertSame($key->thumbprint(), $restored->proofKey?->thumbprint());
        self::assertSame('***', $tokens->__debugInfo()['proofKey']);
        self::assertArrayNotHasKey('proof_key', new TokenSet('at', 'Bearer')->toArray());

        $this->expectException(InvalidArgumentException::class);
        TokenSet::fromArray(['access_token' => 'at', 'token_type' => 'DPoP', 'proof_key' => ['kty' => 'nope']]);
    }

    #[Test]
    public function theArrayConfigurationEnablesDpop(): void
    {
        $dpop = new ExtensionRegistry()->create('dpop', ['algorithm' => 'ES256', 'required' => false, 'key' => 'env://DPOP_KEY']);

        self::assertInstanceOf(Dpop::class, $dpop);
        self::assertSame(SignatureAlgorithm::ES256, $dpop->algorithm);
        self::assertFalse($dpop->required);
        self::assertNotNull($dpop->key);
        self::assertTrue(Dpop::fromArray([])->required);
    }

    #[Test]
    public function keysWithoutAlgorithmInferIt(): void
    {
        $generator = new WebTokenKeyGenerator();
        $withoutAlgorithm = static fn(Jwk $key): Jwk => Jwk::fromArray(array_diff_key($key->toArray(), ['alg' => true]));

        self::assertSame(SignatureAlgorithm::ES384, DpopProofs::algorithm($withoutAlgorithm($generator->generateSigningKey(SignatureAlgorithm::ES384))));
        self::assertSame(SignatureAlgorithm::ES512, DpopProofs::algorithm($withoutAlgorithm($generator->generateSigningKey(SignatureAlgorithm::ES512))));
        self::assertSame(SignatureAlgorithm::EdDSA, DpopProofs::algorithm($withoutAlgorithm($generator->generateSigningKey(SignatureAlgorithm::EdDSA))));
        self::assertSame(SignatureAlgorithm::PS256, DpopProofs::algorithm($withoutAlgorithm($generator->generateSigningKey(SignatureAlgorithm::RS256))));
        self::assertSame(SignatureAlgorithm::RS256, DpopProofs::algorithm($generator->generateSigningKey(SignatureAlgorithm::RS256)), 'a key with "alg" keeps it');
    }

    /**
     * @param array<string, mixed>                              $metadata
     * @param (Closure(ClientConfigurationBuilder): mixed)|null $customize
     */
    private function context(?Dpop $dpop = null, array $metadata = [], ?Closure $customize = null): ClientContext
    {
        $dpop ??= Dpop::create();
        $configuration = TestClients::configuration(
            $metadata + ['token_endpoint' => self::TOKEN_ENDPOINT],
            static function (ClientConfigurationBuilder $builder) use ($dpop, $customize): void {
                $builder->enable($dpop);
                if ($customize !== null) {
                    $customize($builder);
                }
            },
        );

        return TestClients::context($this->test, $configuration);
    }

    /**
     * @return array{array<string, mixed>, array<string, mixed>}
     */
    private static function proof(RequestInterface $request, ?Jwk $key = null): array
    {
        $proof = $request->getHeaderLine('DPoP');
        /** @var array<string, mixed> $header */
        $header = json_decode(Base64Url::decode(explode('.', $proof)[0]), true, flags: \JSON_THROW_ON_ERROR);
        /** @var array<string, mixed> $jwk */
        $jwk = $header['jwk'];
        self::assertIsString($header['alg']);
        $verified = new WebTokenJwsVerifier()->verify($proof, new JwkSet(Jwk::fromArray($jwk)), [SignatureAlgorithm::from($header['alg'])]);
        if ($key !== null) {
            self::assertSame($key->thumbprint(), Jwk::fromArray($jwk)->thumbprint());
        }

        return [$header, $verified->claims()];
    }
}
