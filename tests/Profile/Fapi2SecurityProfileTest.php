<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Profile;

use Closure;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\ClientAuth\ClientSecretJwt;
use Sritterkh\OAuth\ClientAuth\PrivateKeyJwt;
use Sritterkh\OAuth\ClientAuth\TlsClientAuthentication;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Dpop\Dpop;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Mtls\Mtls;
use Sritterkh\OAuth\Profile\Constraint\TokensMustBeSenderConstrained;
use Sritterkh\OAuth\Profile\Fapi2SecurityProfile;
use Sritterkh\OAuth\Profile\Profiles;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Security\SecurityScorer;
use Sritterkh\OAuth\Tests\Fixtures\MockHttpClient;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

/**
 * FAPI 2.0 Security Profile, section 5.3.3 (requirements for clients).
 */
#[CoversClass(Fapi2SecurityProfile::class)]
#[CoversClass(TokensMustBeSenderConstrained::class)]
#[CoversClass(Profiles::class)]
final class Fapi2SecurityProfileTest extends TestCase
{
    private const METADATA = [
        'pushed_authorization_request_endpoint' => TestClients::ISSUER . '/par',
        'authorization_response_iss_parameter_supported' => true,
        'token_endpoint_auth_signing_alg_values_supported' => ['PS256', 'ES256'],
        'dpop_signing_alg_values_supported' => ['ES256'],
    ];

    #[Test]
    public function aCompliantClientUsesParDpopAndStrongAlgorithms(): void
    {
        $configuration = $this->configuration();

        $policy = $configuration->policy;
        self::assertTrue($policy->requirePushedAuthorizationRequests());
        self::assertTrue($policy->requireIssuerParameter());
        self::assertTrue($policy->requirePkce());
        self::assertSame(['baseline', 'oauth21', 'fapi2-security'], $policy->profiles);
        foreach ([$policy->tokenSigningAlgorithms(), $policy->clientAssertionSigningAlgorithms(), $policy->requestObjectSigningAlgorithms(), $policy->dpopSigningAlgorithms()] as $algorithms) {
            self::assertEqualsCanonicalizing([SignatureAlgorithm::PS256, SignatureAlgorithm::ES256, SignatureAlgorithm::EdDSA, SignatureAlgorithm::Ed25519], $algorithms);
        }

        $test = new TestEnvironment();
        $context = TestClients::context($test, $configuration);
        self::assertTrue($context->negotiated()->pushedAuthorizationRequests);
        self::assertSame('A', new SecurityScorer()->assessClient($context)->grade());
    }

    #[Test]
    public function sharedSecretsAreNotAllowed(): void
    {
        $this->expectException(ProfileViolationException::class);
        $this->expectExceptionMessage('"client_secret_jwt" is not allowed');

        $this->configuration(static fn(ClientConfigurationBuilder $b) => $b->clientAuthentication(new ClientSecretJwt(SecretReference::plain(str_repeat('s', 64)))));
    }

    #[Test]
    public function bearerTokensAreNotAllowed(): void
    {
        $this->expectException(ProfileViolationException::class);
        $this->expectExceptionMessage('One of the extensions "dpop", "mtls" is required');

        $this->configuration(dpop: false);
    }

    #[Test]
    public function optionalDpopIsNotEnough(): void
    {
        $this->expectException(ProfileViolationException::class);
        $this->expectExceptionMessage('DPoP must not be optional');

        $this->configuration(static fn(ClientConfigurationBuilder $b) => $b->enable(Dpop::optional()), dpop: false);
    }

    #[Test]
    public function rs256IsNotAllowed(): void
    {
        $this->expectException(ProfileViolationException::class);

        $this->configuration(static fn(ClientConfigurationBuilder $b) => $b->setting(Setting::TokenSigningAlgorithms, ['RS256']));
    }

    #[Test]
    public function serversWithoutParAreIncompatible(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('no PAR endpoint');

        TestClients::context(new TestEnvironment(), $this->configuration(metadata: ['pushed_authorization_request_endpoint' => null]))->metadata();
    }

    #[Test]
    public function serversWithoutIssuerIdentificationAreIncompatible(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('RFC 9207');

        TestClients::context(new TestEnvironment(), $this->configuration(metadata: ['authorization_response_iss_parameter_supported' => null]))->metadata();
    }

    #[Test]
    public function mutualTlsNeedsCertificateBoundTokens(): void
    {
        $withMtls = static fn(ClientConfigurationBuilder $b) => $b->enable(Mtls::withClient(new MockHttpClient()))->clientAuthentication(new TlsClientAuthentication());
        $metadata = ['token_endpoint_auth_methods_supported' => ['tls_client_auth']];

        $bound = $this->configuration($withMtls, $metadata + ['tls_client_certificate_bound_access_tokens' => true], dpop: false);
        self::assertTrue(TestClients::context(new TestEnvironment(), $bound)->negotiated()->pushedAuthorizationRequests);

        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('certificate-bound access tokens');
        TestClients::context(new TestEnvironment(), $this->configuration($withMtls, $metadata, dpop: false))->metadata();
    }

    /**
     * @param (Closure(ClientConfigurationBuilder): mixed)|null $customize
     * @param array<string, mixed>                              $metadata
     */
    private function configuration(?Closure $customize = null, array $metadata = [], bool $dpop = true): ClientConfiguration
    {
        $key = KeyReference::inline((string) json_encode(new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256)->toArray()));

        return TestClients::configuration($metadata + self::METADATA, static function (ClientConfigurationBuilder $builder) use ($key, $customize, $dpop): void {
            $builder->profile(Profiles::fapi2Security())->clientAuthentication(new PrivateKeyJwt($key));
            if ($dpop) {
                $builder->enable(Dpop::create());
            }
            if ($customize !== null) {
                $customize($builder);
            }
        });
    }
}
