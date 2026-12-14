<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Tests\Security;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\WebToken\WebTokenKeyGenerator;
use Authwerk\OAuth\Client\ClientConfigurationBuilder;
use Authwerk\OAuth\ClientAuth\AutomaticClientAuthentication;
use Authwerk\OAuth\ClientAuth\ClientAuthentication;
use Authwerk\OAuth\ClientAuth\ClientAuthenticationMethod;
use Authwerk\OAuth\ClientAuth\ClientSecretJwt;
use Authwerk\OAuth\ClientAuth\PrivateKeyJwt;
use Authwerk\OAuth\Credential\KeyReference;
use Authwerk\OAuth\Credential\SecretReference;
use Authwerk\OAuth\Exception\ProviderIncompatibleException;
use Authwerk\OAuth\Metadata\AuthorizationServerMetadata;
use Authwerk\OAuth\Profile\Profiles;
use Authwerk\OAuth\Profile\Setting;
use Authwerk\OAuth\Security\NegotiatedSecurity;
use Authwerk\OAuth\Security\SecurityNegotiator;
use Authwerk\OAuth\Tests\Fixtures\TestClients;
use Authwerk\OAuth\Tests\Fixtures\TestEnvironment;
use Closure;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(SecurityNegotiator::class)]
#[CoversClass(NegotiatedSecurity::class)]
#[CoversClass(AutomaticClientAuthentication::class)]
final class SecurityNegotiatorTest extends TestCase
{
    private const SECRET_40 = 'a-secret-of-forty-bytes-0123456789abcdef';
    private const SECRET_64 = 'a-very-long-secret-of-sixty-four-bytes-0123456789abcdefghijklmno';

    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
    }

    #[Test]
    public function aPrivateKeyWinsOverASecretAndUsesTheStrongestCommonAlgorithm(): void
    {
        $key = self::ecKey();
        $negotiated = $this->negotiate(
            new AutomaticClientAuthentication(SecretReference::plain(self::SECRET_40), $key),
            ['token_endpoint_auth_signing_alg_values_supported' => ['RS256', 'ES256', 'HS256']],
        );

        self::assertSame(ClientAuthenticationMethod::PrivateKeyJwt, $negotiated->clientAuthenticationMethod);
        self::assertSame(SignatureAlgorithm::ES256, $negotiated->clientAssertionAlgorithm);
    }

    #[Test]
    public function aLongSecretUsesClientSecretJwtWithTheStrongestHmacItSupports(): void
    {
        $negotiated = $this->negotiate(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET_40)));
        self::assertSame(ClientAuthenticationMethod::ClientSecretJwt, $negotiated->clientAuthenticationMethod);
        self::assertSame(SignatureAlgorithm::HS256, $negotiated->clientAssertionAlgorithm, '320 bits are not enough for HS384');

        $negotiated = $this->negotiate(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET_64)), ['token_endpoint_auth_signing_alg_values_supported' => ['HS256', 'HS512']]);
        self::assertSame(SignatureAlgorithm::HS512, $negotiated->clientAssertionAlgorithm);
    }

    #[Test]
    public function aShortSecretFallsBackToBasicAuthentication(): void
    {
        $negotiated = $this->negotiate(new AutomaticClientAuthentication(SecretReference::plain('short')));

        self::assertSame(ClientAuthenticationMethod::ClientSecretBasic, $negotiated->clientAuthenticationMethod);
        self::assertNull($negotiated->clientAssertionAlgorithm);
    }

    #[Test]
    public function theServerAndTheProfilesLimitTheChoice(): void
    {
        $negotiated = $this->negotiate(
            new AutomaticClientAuthentication(SecretReference::plain(self::SECRET_40), self::ecKey()),
            ['token_endpoint_auth_methods_supported' => ['client_secret_post', 'client_secret_basic']],
            static fn(ClientConfigurationBuilder $b) => $b->setting(Setting::ClientAuthenticationMethods, ['client_secret_post', 'private_key_jwt']),
        );

        self::assertSame(ClientAuthenticationMethod::ClientSecretPost, $negotiated->clientAuthenticationMethod);
    }

    #[Test]
    public function withoutCredentialsTheClientIsPublic(): void
    {
        $authentication = new AutomaticClientAuthentication();

        self::assertSame([ClientAuthenticationMethod::None], $authentication->methods());
        self::assertSame(ClientAuthenticationMethod::None, $this->negotiate($authentication)->clientAuthenticationMethod);
        self::assertNull($authentication->secret());
        self::assertNull($authentication->key());
        self::assertSame([], $authentication->validate(TestClients::configuration()->policy));
    }

    #[Test]
    public function noCommonMethodIsIncompatible(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('No client authentication method is supported');

        $this->negotiate(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET_40)), ['token_endpoint_auth_methods_supported' => ['private_key_jwt']]);
    }

    #[Test]
    public function aKeyThatCannotProduceAnyServerAlgorithmIsIncompatible(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('No client assertion algorithm for "private_key_jwt"');

        $this->negotiate(new PrivateKeyJwt(self::ecKey()), ['token_endpoint_auth_signing_alg_values_supported' => ['RS256']]);
    }

    #[Test]
    public function aConfiguredAlgorithmMustBeSupportedByTheServer(): void
    {
        $this->expectException(ProviderIncompatibleException::class);

        $this->negotiate(new ClientSecretJwt(SecretReference::plain(self::SECRET_64), SignatureAlgorithm::HS512), ['token_endpoint_auth_signing_alg_values_supported' => ['HS256']]);
    }

    #[Test]
    public function theStrongestPkceMethodIsChosen(): void
    {
        $legacy = static fn(ClientConfigurationBuilder $b) => $b->profile(Profiles::legacy())->setting(Setting::PkceMethods, ['plain', 'S256']);

        self::assertSame('S256', $this->negotiate(null, ['code_challenge_methods_supported' => ['plain', 'S256']], $legacy)->pkceMethod);
        self::assertSame('plain', $this->negotiate(null, ['code_challenge_methods_supported' => ['plain']], $legacy)->pkceMethod);
        self::assertSame('S256', $this->negotiate(null, ['code_challenge_methods_supported' => null])->pkceMethod);
    }

    #[Test]
    public function theIssuerParameterIsRequiredWhenAdvertisedOrConfigured(): void
    {
        self::assertFalse($this->negotiate()->issuerParameterRequired);
        self::assertTrue($this->negotiate(null, ['authorization_response_iss_parameter_supported' => true])->issuerParameterRequired);
        self::assertTrue($this->negotiate(null, ['authorization_response_iss_parameter_supported' => true], static fn(ClientConfigurationBuilder $b) => $b->setting(Setting::RequireIssuerParameter, true))->issuerParameterRequired);
    }

    #[Test]
    public function theResultCanBeDescribed(): void
    {
        $description = $this->negotiate(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET_40)))->describe();

        self::assertSame('client_secret_jwt', $description['client_authentication_method']);
        self::assertSame('HS256', $description['client_assertion_algorithm']);
        self::assertSame('S256', $description['pkce_method']);
        self::assertFalse($description['issuer_parameter_required']);
        self::assertSame(['EdDSA', 'Ed25519', 'PS256', 'ES256'], \array_slice($description['token_signing_algorithms'], 0, 4));
        self::assertSame([], $description['extensions']);
    }

    #[Test]
    public function tokenRequestsUseTheNegotiatedMethod(): void
    {
        $context = TestClients::context($this->test, TestClients::configuration(
            customize: static fn(ClientConfigurationBuilder $b) => $b->clientAuthentication(new AutomaticClientAuthentication(SecretReference::plain(self::SECRET_40))),
        ));
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer']);

        $context->transport->postForm($context->authenticate(new \Authwerk\OAuth\Http\FormRequest(TestClients::ISSUER . '/token', [])), 'token endpoint');

        $parameters = $this->test->http->lastFormParameters();
        self::assertSame('urn:ietf:params:oauth:client-assertion-type:jwt-bearer', $parameters['client_assertion_type']);
        self::assertSame('', $this->test->http->lastRequest()->getHeaderLine('Authorization'));
    }

    #[Test]
    public function automaticAuthenticationDelegatesToEveryMethod(): void
    {
        $authentication = new AutomaticClientAuthentication(SecretReference::plain(self::SECRET_40), self::ecKey());
        $metadata = AuthorizationServerMetadata::fromArray(TestClients::metadataArray());
        $policy = TestClients::configuration()->policy;
        $request = new \Authwerk\OAuth\Http\FormRequest(TestClients::ISSUER . '/token', []);
        $context = static fn(?ClientAuthenticationMethod $method, ?SignatureAlgorithm $algorithm = null): \Authwerk\OAuth\ClientAuth\ClientAuthenticationContext => new \Authwerk\OAuth\ClientAuth\ClientAuthenticationContext('c', $metadata, $policy, new TestEnvironment()->environment, $method, $algorithm);

        self::assertArrayHasKey('client_assertion', $authentication->authenticate($request, $context(null, SignatureAlgorithm::ES256))->parameters, 'the first method is the default');
        self::assertArrayHasKey('client_assertion', $authentication->authenticate($request, $context(ClientAuthenticationMethod::ClientSecretJwt, SignatureAlgorithm::HS256))->parameters);
        self::assertArrayHasKey('Authorization', $authentication->authenticate($request, $context(ClientAuthenticationMethod::ClientSecretBasic))->headers);
        self::assertArrayHasKey('client_secret', $authentication->authenticate($request, $context(ClientAuthenticationMethod::ClientSecretPost))->parameters);
        self::assertSame(['client_id' => 'c'], $authentication->authenticate($request, $context(ClientAuthenticationMethod::None))->parameters);
    }

    /**
     * @param array<string, mixed>                       $metadata
     * @param (Closure(ClientConfigurationBuilder): mixed)|null $customize
     */
    private function negotiate(?ClientAuthentication $authentication = null, array $metadata = [], ?Closure $customize = null): NegotiatedSecurity
    {
        $configuration = TestClients::configuration($metadata, static function (ClientConfigurationBuilder $b) use ($authentication, $customize): void {
            if ($authentication !== null) {
                $b->clientAuthentication($authentication);
            }
            if ($customize !== null) {
                $customize($b);
            }
        });

        return new SecurityNegotiator($this->test->environment)->negotiate($configuration, AuthorizationServerMetadata::fromArray(TestClients::metadataArray($metadata)));
    }

    private static function ecKey(): KeyReference
    {
        return KeyReference::inline((string) json_encode(new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256)->toArray()));
    }
}
