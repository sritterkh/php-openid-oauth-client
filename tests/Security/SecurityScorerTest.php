<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Security;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\ClientAuth\ClientSecretPost;
use Sritterkh\OAuth\ClientAuth\NoClientAuthentication;
use Sritterkh\OAuth\ClientAuth\PrivateKeyJwt;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Jar\Jar;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Profile\Profiles;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Security\AssessmentSubject;
use Sritterkh\OAuth\Security\Check\ClientAuthenticationCheck;
use Sritterkh\OAuth\Security\Check\ProfileCheck;
use Sritterkh\OAuth\Security\Check\ProtocolCheck;
use Sritterkh\OAuth\Security\Check\ServerFeatureCheck;
use Sritterkh\OAuth\Security\Check\TransportCheck;
use Sritterkh\OAuth\Security\Finding;
use Sritterkh\OAuth\Security\SecurityCheck;
use Sritterkh\OAuth\Security\SecurityRating;
use Sritterkh\OAuth\Security\SecurityReport;
use Sritterkh\OAuth\Security\SecurityScorer;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

#[CoversClass(SecurityScorer::class)]
#[CoversClass(SecurityReport::class)]
#[CoversClass(Finding::class)]
#[CoversClass(AssessmentSubject::class)]
#[CoversClass(ProfileCheck::class)]
#[CoversClass(TransportCheck::class)]
#[CoversClass(ClientAuthenticationCheck::class)]
#[CoversClass(ProtocolCheck::class)]
#[CoversClass(ServerFeatureCheck::class)]
final class SecurityScorerTest extends TestCase
{
    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
    }

    #[Test]
    public function aStrongSetupScoresExcellent(): void
    {
        $key = KeyReference::inline((string) json_encode(new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256)->toArray()));
        $configuration = TestClients::configuration(
            ['authorization_response_iss_parameter_supported' => true, 'id_token_signing_alg_values_supported' => ['ES256', 'RS256']],
            static fn(ClientConfigurationBuilder $b) => $b
                ->clientAuthentication(new PrivateKeyJwt($key))
                ->profile(Profiles::oauth21())
                ->setting(Setting::TokenSigningAlgorithms, ['ES256', 'PS256'])
                ->setting(Setting::MaxClockSkew, 30),
        );

        $report = new SecurityScorer()->assessClient(TestClients::context($this->test, $configuration));

        self::assertSame(SecurityRating::Excellent, $report->rating);
        self::assertSame('A', $report->grade());
        self::assertSame(95, $report->score);
        self::assertSame(['tokens.bearer'], \array_map(static fn(Finding $f): string => $f->id, $report->issues()));
        self::assertSame('client_authentication.private_key_jwt', $report->findingsFor('client.authentication')[0]->id ?? null);
        self::assertSame('client_assertion_algorithm.ES256', $report->findingsFor('client.authentication.algorithm')[0]->id ?? null);
        self::assertSame('token_signing_algorithms.weakest_ES256', $report->findingsFor('settings.token_signing_algorithms')[0]->id ?? null, 'only algorithms the server supports count');
    }

    #[Test]
    public function aWeakSetupIsFlaggedWithRecommendations(): void
    {
        $configuration = ClientConfiguration::builder('weak')
            ->issuer('http://op.internal')
            ->clientId('c')
            ->clientAuthentication(new ClientSecretPost(SecretReference::plain('short')))
            ->redirectUri('http://rp.internal/callback')
            ->profile(Profiles::legacy())
            ->setting(Setting::MaxClockSkew, 600)
            ->setting(Setting::TransactionLifetime, 3600)
            ->build();

        $report = new SecurityScorer()->assess(new AssessmentSubject($configuration, null, null, $this->test->environment->keys));

        self::assertSame(SecurityRating::Insecure, $report->rating);
        self::assertSame('F', $report->grade());
        self::assertSame(0, $report->score);
        $ids = \array_map(static fn(Finding $f): string => $f->id, $report->issues());
        self::assertSame('transport.plain_http', $ids[0], 'the worst issues come first');
        foreach (['profile.legacy', 'client_authentication.client_secret_post', 'client_secret.short', 'setting.max_clock_skew', 'setting.transaction_lifetime'] as $expected) {
            self::assertContains($expected, $ids);
        }
        self::assertNotNull($report->findingsFor('client.authentication')[0]->recommendation ?? null);
    }

    #[Test]
    public function theConfigurationCanBeAssessedWithoutContactingTheServer(): void
    {
        $report = new SecurityScorer()->assessConfiguration(TestClients::configuration());

        self::assertSame([], $this->test->http->requests);
        self::assertSame('client_authentication.client_secret_basic', $report->findingsFor('client')[0]->id ?? null);
        self::assertSame('profile.baseline', $report->findingsFor('profiles')[0]->id ?? null);
        self::assertSame('issuer_identification.missing', $report->findingsFor('server')[0]->id ?? null);
        self::assertSame(SecurityRating::Good, $report->rating);
    }

    #[Test]
    public function anUnusableServerIsReportedInsteadOfThrown(): void
    {
        $configuration = TestClients::configuration(['token_endpoint_auth_methods_supported' => ['tls_client_auth']]);

        $report = new SecurityScorer()->assessClient(TestClients::context($this->test, $configuration));

        self::assertSame('server.unusable', $report->findings[0]->id);
        self::assertSame(SecurityRating::Insecure, $report->rating);
    }

    #[Test]
    public function serverFeaturesTheClientDoesNotUseAreRecommended(): void
    {
        $configuration = TestClients::configuration([
            'pushed_authorization_request_endpoint' => TestClients::ISSUER . '/par',
            'dpop_signing_alg_values_supported' => ['ES256'],
        ]);

        $report = new SecurityScorer()->assessClient(TestClients::context($this->test, $configuration));

        self::assertSame(['tokens.bearer'], \array_map(static fn(Finding $f): string => $f->id, $report->findingsFor('extensions')));
        self::assertStringContainsString('enable DPoP', (string) $report->findingsFor('extensions')[0]?->recommendation);
        self::assertSame('authorization_request.par', $report->findingsFor('settings.pushed_authorization_requests')[0]->id ?? null, 'PAR is negotiated automatically');
    }

    #[Test]
    public function parFindingsReflectConfigurationAndServer(): void
    {
        $disabled = TestClients::configuration(customize: static fn(ClientConfigurationBuilder $b) => $b->setting(Setting::PushedAuthorizationRequests, false));

        self::assertSame('authorization_request.par_disabled', new SecurityScorer()->assessConfiguration($disabled)->findingsFor('settings.pushed_authorization_requests')[0]->id ?? null);
        self::assertSame('authorization_request.par_when_supported', new SecurityScorer()->assessConfiguration(TestClients::configuration())->findingsFor('settings.pushed_authorization_requests')[0]->id ?? null);
        self::assertSame('authorization_request.par_unsupported', new SecurityScorer()->assessClient(TestClients::context($this->test))->findingsFor('server.pushed_authorization_request_endpoint')[0]->id ?? null);
    }

    #[Test]
    public function requestObjectsAreRated(): void
    {
        $signed = TestClients::configuration(customize: static fn(ClientConfigurationBuilder $b) => $b->enable(Jar::byValue()));
        $unsigned = TestClients::configuration(customize: static fn(ClientConfigurationBuilder $b) => $b->enable(Jar::unsigned()));

        self::assertSame('authorization_request.jar', new SecurityScorer()->assessConfiguration($signed)->findingsFor('extensions.jar')[0]->id ?? null);
        $finding = new SecurityScorer()->assessConfiguration($unsigned)->findingsFor('extensions.jar')[0] ?? null;
        self::assertSame(['authorization_request.jar_unsigned', SecurityRating::Weak], [$finding?->id, $finding?->rating]);
    }

    #[Test]
    public function credentialProblemsAndKeySizesAreReported(): void
    {
        $rsa = KeyReference::inline((string) json_encode(new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::PS256)->toArray()));
        $withRsa = TestClients::configuration(customize: static fn(ClientConfigurationBuilder $b) => $b->clientAuthentication(new AutomaticClientAuthentication(null, $rsa)));
        $unresolvable = TestClients::configuration(customize: static fn(ClientConfigurationBuilder $b) => $b->clientAuthentication(new PrivateKeyJwt(KeyReference::environment('OAUTH_UNSET'))));

        $rsaReport = new SecurityScorer()->assessClient(TestClients::context($this->test, $withRsa));
        $unresolvableReport = new SecurityScorer()->assess(new AssessmentSubject($unresolvable, null, null, $this->test->environment->keys));

        self::assertSame('client_key.rsa_2048', $rsaReport->findingsFor('client.authentication.key')[0]->id ?? null);
        self::assertSame('client_credentials.unresolvable', $unresolvableReport->findingsFor('client.authentication')[1]->id ?? null);
    }

    #[Test]
    public function publicClientsAreConsideredWeakForServerSideApplications(): void
    {
        $report = new SecurityScorer()->assessConfiguration(TestClients::configuration(customize: static fn(ClientConfigurationBuilder $b) => $b->clientAuthentication(new NoClientAuthentication())));

        self::assertSame(SecurityRating::Weak, $report->findingsFor('client.authentication')[0]?->rating);
    }

    #[Test]
    public function customChecksCanBeAdded(): void
    {
        $check = new class implements SecurityCheck {
            public function assess(AssessmentSubject $subject): iterable
            {
                yield new Finding('custom.check', SecurityRating::Weak, 'custom', 'Custom finding.', 'Fix it.', 'Internal policy 7');
            }
        };

        $scorer = new SecurityScorer()->withCheck($check);
        $onlyCustom = new SecurityScorer($check);

        self::assertSame('custom.check', $scorer->assessConfiguration(TestClients::configuration())->findingsFor('custom')[0]->id ?? null);
        self::assertSame([
            'score' => 85,
            'rating' => 'good',
            'grade' => 'B',
            'findings' => [['id' => 'custom.check', 'rating' => 'weak', 'subject' => 'custom', 'message' => 'Custom finding.', 'recommendation' => 'Fix it.', 'reference' => 'Internal policy 7', 'parameters' => [], 'message_key' => 'custom.check', 'recommendation_key' => 'custom.check']],
        ], $onlyCustom->assessConfiguration(TestClients::configuration())->toArray());
    }

    #[Test]
    public function ratingsBetweenTheExtremesMapToGrades(): void
    {
        $acceptable = static fn(int $count): SecurityReport => new SecurityReport(array_fill(0, $count, new Finding('x', SecurityRating::Weak, 's', 'm')));

        self::assertSame('C', $acceptable(2)->grade());
        self::assertSame('D', $acceptable(4)->grade());
        self::assertSame([], new SecurityReport([])->issues());
        self::assertSame(100, new SecurityReport([new Finding('ok', SecurityRating::Excellent, 's', 'm')])->score);
    }

    #[Test]
    public function loopbackHttpIsReportedHonestly(): void
    {
        $configuration = ClientConfiguration::builder('local')->issuer('http://localhost:8081/realms/dev')->clientId('c')->redirectUri('http://localhost:8080/callback')->build();

        $finding = new SecurityScorer()->assessConfiguration($configuration)->findingsFor('settings.require_https')[0] ?? null;

        self::assertSame('transport.loopback_http', $finding?->id);
        self::assertSame(SecurityRating::Good, $finding->rating);
    }

    #[Test]
    public function hmacAssertionsAreNotRatedTwice(): void
    {
        $configuration = TestClients::configuration(customize: static fn(ClientConfigurationBuilder $b) => $b->clientAuthentication(new AutomaticClientAuthentication(SecretReference::plain('a-secret-of-forty-bytes-0123456789abcdef'))));

        $report = new SecurityScorer()->assessClient(TestClients::context($this->test, $configuration));

        self::assertSame(['client_authentication.client_secret_jwt'], \array_map(static fn(Finding $f): string => $f->id, $report->findingsFor('client.authentication')));
    }

    #[Test]
    public function httpEndpointsOfTheServerAreFlagged(): void
    {
        $configuration = TestClients::configuration(customize: static fn(ClientConfigurationBuilder $b) => $b->profile(Profiles::legacy()));
        $metadata = AuthorizationServerMetadata::fromArray(TestClients::metadataArray(['token_endpoint' => 'http://op.example/token']));

        $report = new SecurityScorer()->assess(new AssessmentSubject($configuration, $metadata));

        self::assertSame('transport.plain_http', $report->findingsFor('server.token_endpoint')[0]->id ?? null);
    }
}
