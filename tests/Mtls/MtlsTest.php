<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Mtls;

use Closure;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\ClientAuth\TlsClientAuthentication;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Grant\ClientCredentialsGrant;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Mtls\Mtls;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Security\Finding;
use Sritterkh\OAuth\Security\SecurityScorer;
use Sritterkh\OAuth\Tests\Fixtures\MockHttpClient;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

/**
 * RFC 8705 (mutual TLS).
 */
#[CoversClass(Mtls::class)]
#[CoversClass(TlsClientAuthentication::class)]
#[CoversClass(ClientContext::class)]
#[CoversClass(AuthorizationServerMetadata::class)]
final class MtlsTest extends TestCase
{
    private const ALIASES = [
        'token_endpoint' => TestClients::ISSUER . '/mtls/token',
        'revocation_endpoint' => TestClients::ISSUER . '/mtls/revoke',
        'unknown_endpoint' => TestClients::ISSUER . '/mtls/unknown',
    ];

    private TestEnvironment $test;
    private MockHttpClient $mtlsClient;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
        $this->mtlsClient = new MockHttpClient();
    }

    /**
     * Sections 2 and 5: the certificate authenticates the client at the mutual-TLS alias of the token endpoint.
     */
    #[Test]
    public function requestsGoThroughTheCertificateClientToTheAliases(): void
    {
        $this->mtlsClient->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer']);

        new ClientCredentialsGrant($this->context(new TlsClientAuthentication()))->request();

        self::assertSame([], $this->test->http->requests, 'the regular client is not used');
        $request = $this->mtlsClient->lastRequest();
        self::assertSame(TestClients::ISSUER . '/mtls/token', (string) $request->getUri());
        self::assertSame(TestClients::CLIENT_ID, $this->mtlsClient->lastFormParameters()['client_id'] ?? null);
        self::assertFalse($request->hasHeader('Authorization'));
    }

    #[Test]
    public function aliasesReplaceOnlyKnownEndpoints(): void
    {
        $metadata = AuthorizationServerMetadata::fromArray(TestClients::metadataArray(['mtls_endpoint_aliases' => self::ALIASES]))->withMtlsEndpointAliases();

        self::assertSame(TestClients::ISSUER . '/mtls/token', $metadata->tokenEndpoint());
        self::assertSame(TestClients::ISSUER . '/mtls/revoke', $metadata->revocationEndpoint());
        self::assertSame(TestClients::ISSUER . '/introspect', $metadata->introspectionEndpoint());
        self::assertNull($metadata->get('unknown_endpoint'));

        $withoutAliases = AuthorizationServerMetadata::fromArray(TestClients::metadataArray());
        self::assertSame($withoutAliases, $withoutAliases->withMtlsEndpointAliases());
    }

    #[Test]
    public function theMetadataIsCheckedOnce(): void
    {
        $context = $this->context(new TlsClientAuthentication());

        self::assertSame($context->metadata(), $context->metadata());
        self::assertSame(ClientAuthenticationMethod::TlsClientAuth, $context->negotiated()->clientAuthenticationMethod);
    }

    #[Test]
    public function selfSignedCertificatesAreAMethodOfTheirOwn(): void
    {
        $authentication = TlsClientAuthentication::selfSigned();

        self::assertSame([ClientAuthenticationMethod::SelfSignedTlsClientAuth], $authentication->methods());
        self::assertSame(ClientAuthenticationMethod::SelfSignedTlsClientAuth, $this->context($authentication)->negotiated()->clientAuthenticationMethod);
    }

    #[Test]
    public function certificateAuthenticationNeedsTheExtension(): void
    {
        $this->expectException(ProfileViolationException::class);
        $this->expectExceptionMessage('requires the "mtls" extension');

        TestClients::configuration(customize: static fn(ClientConfigurationBuilder $b) => $b->clientAuthentication(new TlsClientAuthentication()));
    }

    #[Test]
    public function profilesCanForbidCertificateAuthentication(): void
    {
        $this->expectException(ProfileViolationException::class);
        $this->expectExceptionMessage('"tls_client_auth" is not allowed');

        $this->context(new TlsClientAuthentication(), static fn(ClientConfigurationBuilder $b) => $b->setting(Setting::ClientAuthenticationMethods, ['private_key_jwt']));
    }

    #[Test]
    public function certificateBoundTokensAreRated(): void
    {
        $bound = new SecurityScorer()->assessClient($this->context(new TlsClientAuthentication()));
        self::assertSame(['tokens.mtls'], \array_map(static fn(Finding $f): string => $f->id, $bound->findingsFor('extensions.mtls')));
        self::assertNotContains('tokens.bearer', \array_map(static fn(Finding $f): string => $f->id, $bound->findings), 'no bearer token warning');

        $unbound = new SecurityScorer()->assessClient($this->context(new TlsClientAuthentication(), metadata: ['tls_client_certificate_bound_access_tokens' => false]));
        self::assertSame('tokens.mtls_unbound', $unbound->findingsFor('extensions.mtls')[0]->id ?? null);
    }

    /**
     * @param (Closure(ClientConfigurationBuilder): mixed)|null $customize
     * @param array<string, mixed>                               $metadata
     */
    private function context(TlsClientAuthentication $authentication, ?Closure $customize = null, array $metadata = []): ClientContext
    {
        $mtls = Mtls::withClient($this->mtlsClient);
        $configuration = TestClients::configuration(
            $metadata + [
                'mtls_endpoint_aliases' => self::ALIASES,
                'tls_client_certificate_bound_access_tokens' => true,
                'token_endpoint_auth_methods_supported' => ['tls_client_auth', 'self_signed_tls_client_auth', 'private_key_jwt'],
            ],
            static function (ClientConfigurationBuilder $builder) use ($mtls, $authentication, $customize): void {
                $builder->enable($mtls)->clientAuthentication($authentication);
                if ($customize !== null) {
                    $customize($builder);
                }
            },
        );

        return TestClients::context($this->test, $configuration);
    }
}
