<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\ClientAuth;

use InvalidArgumentException;
use OpenSSLAsymmetricKey;
use OpenSSLCertificateSigningRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\WebToken\WebTokenJwsVerifier;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuth\ClientAuth\ClientAssertion;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationContext;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\ClientAuth\ClientSecretBasic;
use Sritterkh\OAuth\ClientAuth\ClientSecretJwt;
use Sritterkh\OAuth\ClientAuth\ClientSecretPost;
use Sritterkh\OAuth\ClientAuth\NoClientAuthentication;
use Sritterkh\OAuth\ClientAuth\PrivateKeyJwt;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Profile\EffectivePolicy;
use Sritterkh\OAuth\Profile\Profiles;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

#[CoversClass(NoClientAuthentication::class)]
#[CoversClass(ClientSecretBasic::class)]
#[CoversClass(ClientSecretPost::class)]
#[CoversClass(ClientSecretJwt::class)]
#[CoversClass(PrivateKeyJwt::class)]
#[CoversClass(ClientAssertion::class)]
#[CoversClass(ClientAuthenticationContext::class)]
final class ClientAuthenticationTest extends TestCase
{
    private const LONG_SECRET = 'a-client-secret-of-at-least-32-bytes!';

    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
    }

    #[Test]
    public function publicClientsSendOnlyTheirId(): void
    {
        $authentication = new NoClientAuthentication();
        $request = $authentication->authenticate($this->request(), $this->context());

        self::assertSame(ClientAuthenticationMethod::None, $authentication->methods()[0]);
        self::assertSame([], $authentication->validate(EffectivePolicy::create([])));
        self::assertSame(['grant_type' => 'authorization_code', 'client_id' => 'client:1'], $request->parameters);
        self::assertSame([], $request->headers);
    }

    /**
     * RFC 6749, section 2.3.1: ID and secret are form-urlencoded before Base64 encoding.
     */
    #[Test]
    public function basicAuthenticationEncodesTheCredentials(): void
    {
        $authentication = new ClientSecretBasic(SecretReference::plain('s3cr3t pässword/+'));
        $request = $authentication->authenticate($this->request(), $this->context());

        self::assertSame(ClientAuthenticationMethod::ClientSecretBasic, $authentication->methods()[0]);
        self::assertSame([], $authentication->validate(EffectivePolicy::create([])));
        self::assertSame('Basic ' . base64_encode('client%3A1:s3cr3t+p%C3%A4ssword%2F%2B'), $request->headers['Authorization']);
        self::assertArrayNotHasKey('client_secret', $request->parameters);
    }

    #[Test]
    public function postAuthenticationSendsTheCredentialsInTheBody(): void
    {
        $authentication = new ClientSecretPost(SecretReference::plain('secret'));
        $request = $authentication->authenticate($this->request(), $this->context());

        self::assertSame(ClientAuthenticationMethod::ClientSecretPost, $authentication->methods()[0]);
        self::assertSame([], $authentication->validate(EffectivePolicy::create([])));
        self::assertSame('client:1', $request->parameters['client_id']);
        self::assertSame('secret', $request->parameters['client_secret']);
    }

    #[Test]
    public function clientSecretJwtCreatesAValidAssertion(): void
    {
        $authentication = new ClientSecretJwt(SecretReference::plain(self::LONG_SECRET));
        $request = $authentication->authenticate($this->request(), $this->context());

        self::assertSame(ClientAuthenticationMethod::ClientSecretJwt, $authentication->methods()[0]);
        self::assertSame(ClientAssertion::TYPE, $request->parameters['client_assertion_type']);
        $claims = $this->verify($request, new JwkSet(Jwk::fromArray(['kty' => 'oct', 'k' => rtrim(strtr(base64_encode(self::LONG_SECRET), '+/', '-_'), '=')])), SignatureAlgorithm::HS256);
        self::assertSame('client:1', $claims['iss']);
        self::assertSame('client:1', $claims['sub']);
        self::assertSame(TestClients::ISSUER, $claims['aud']);
        self::assertSame($this->test->clock->now()->getTimestamp(), $claims['iat']);
        self::assertIsInt($claims['exp']);
        self::assertIsInt($claims['iat']);
        self::assertSame(60, $claims['exp'] - $claims['iat']);
        self::assertIsString($claims['jti']);
        self::assertSame(43, \strlen($claims['jti']));
    }

    #[Test]
    public function clientSecretJwtRejectsShortSecrets(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('could not be signed with "HS256"');

        new ClientSecretJwt(SecretReference::plain('short'))->authenticate($this->request(), $this->context());
    }

    #[Test]
    public function clientSecretJwtRequiresAnHmacAlgorithm(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new ClientSecretJwt(SecretReference::plain(self::LONG_SECRET), SignatureAlgorithm::RS256);
    }

    #[Test]
    public function privateKeyJwtUsesTheBestAlgorithmSupportedByBothSides(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'client-key');
        $authentication = new PrivateKeyJwt(KeyReference::inline((string) json_encode($key->toArray())));
        $context = $this->context(['token_endpoint_auth_signing_alg_values_supported' => ['RS256', 'ES256']]);

        $request = $authentication->authenticate($this->request(), $context);

        self::assertSame(ClientAuthenticationMethod::PrivateKeyJwt, $authentication->methods()[0]);
        self::assertSame('inline:(redacted)', $authentication->key()->describe());
        $claims = $this->verify($request, new JwkSet($key->toPublic()), SignatureAlgorithm::ES256);
        self::assertSame('client:1', $claims['iss']);
    }

    #[Test]
    public function privateKeyJwtUsesAConfiguredAlgorithm(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256);
        $authentication = new PrivateKeyJwt(KeyReference::inline((string) json_encode($key->toArray())), SignatureAlgorithm::ES256);

        $request = $authentication->authenticate($this->request(), $this->context());

        self::assertSame([], $authentication->validate(EffectivePolicy::create([])));
        $this->verify($request, new JwkSet($key->toPublic()), SignatureAlgorithm::ES256);
    }

    /**
     * Microsoft Entra ID identifies certificate credentials by thumbprint in the assertion header.
     */
    #[Test]
    public function privateKeyJwtWithACertificateSendsItsThumbprints(): void
    {
        $key = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
        self::assertInstanceOf(OpenSSLAsymmetricKey::class, $key);
        $csrKey = $key; // passed by reference
        $csr = openssl_csr_new(['commonName' => 'client'], $csrKey, ['digest_alg' => 'sha256']);
        self::assertTrue($csr instanceof OpenSSLCertificateSigningRequest);
        $certificate = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha256']);
        self::assertNotFalse($certificate);
        $privatePem = self::export($key);
        self::assertTrue(openssl_x509_export($certificate, $certificatePem));
        self::assertIsString($certificatePem);
        $authentication = new PrivateKeyJwt(KeyReference::inline($privatePem . $certificatePem), SignatureAlgorithm::PS256);

        $request = $authentication->authenticate($this->request(), $this->context());

        $keys = $this->test->environment->keys->keys(KeyReference::inline($privatePem . $certificatePem));
        $verified = new WebTokenJwsVerifier()->verify($request->parameters['client_assertion'], $keys->toPublic(), [SignatureAlgorithm::PS256]);
        self::assertSame($keys->keys()[0]?->toArray()['x5t#S256'] ?? null, $verified->header['x5t#S256']);
        self::assertIsString($verified->header['x5t']);
    }

    #[Test]
    public function privateKeyJwtFailsWithoutAUsableKey(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256);
        $authentication = new PrivateKeyJwt(KeyReference::inline((string) json_encode($key->toPublic()->toArray())));

        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('contains no private key for any usable algorithm (PS256, ES256');

        $authentication->authenticate($this->request(), $this->context());
    }

    #[Test]
    public function privateKeyJwtFailsIfNoAlgorithmIsSupportedByBothSides(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256);
        $authentication = new PrivateKeyJwt(KeyReference::inline((string) json_encode($key->toArray())));

        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('none supported by both client and server');

        $authentication->authenticate($this->request(), $this->context(['token_endpoint_auth_signing_alg_values_supported' => ['HS256']]));
    }

    #[Test]
    public function privateKeyJwtRejectsSymmetricAndDisallowedAlgorithms(): void
    {
        $reference = KeyReference::file('/k.json');

        self::assertSame(['private_key_jwt requires an asymmetric algorithm, "HS256" given.'], new PrivateKeyJwt($reference, SignatureAlgorithm::HS256)->validate(EffectivePolicy::create([])));
        self::assertSame([], new PrivateKeyJwt($reference)->validate(EffectivePolicy::create([Profiles::oauth21()])));
    }

    /**
     * @param array<string, mixed> $metadata
     */
    private function context(array $metadata = []): ClientAuthenticationContext
    {
        return new ClientAuthenticationContext(
            'client:1',
            AuthorizationServerMetadata::fromArray(TestClients::metadataArray($metadata)),
            EffectivePolicy::create([]),
            $this->test->environment,
        );
    }

    private function request(): FormRequest
    {
        return new FormRequest(TestClients::ISSUER . '/token', ['grant_type' => 'authorization_code']);
    }

    /**
     * @return array<string, mixed>
     */
    private function verify(FormRequest $request, JwkSet $keys, SignatureAlgorithm $algorithm): array
    {
        self::assertSame('client:1', $request->parameters['client_id']);
        $verified = new WebTokenJwsVerifier()->verify($request->parameters['client_assertion'], $keys, [$algorithm]);
        self::assertSame('JWT', $verified->header['typ']);

        return $verified->claims();
    }

    private static function export(OpenSSLAsymmetricKey $key, ?string $passphrase = null): string
    {
        self::assertTrue(openssl_pkey_export($key, $pem, $passphrase));
        self::assertIsString($pem);

        return $pem;
    }
}
