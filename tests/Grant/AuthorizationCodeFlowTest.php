<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Grant;

use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\Exception\AccessDeniedException;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\IssuerMismatchException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Exception\TransactionException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationCodeFlow;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationCodeResult;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationRedirect;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationRequest;
use Sritterkh\OAuth\Grant\AuthorizationCode\InMemoryTransactionStore;
use Sritterkh\OAuth\Grant\AuthorizationCode\IssuerIdentification;
use Sritterkh\OAuth\Grant\AuthorizationCode\Pkce;
use Sritterkh\OAuth\Grant\TokenEndpoint;
use Sritterkh\OAuth\Profile\Profiles;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

#[CoversClass(AuthorizationCodeFlow::class)]
#[CoversClass(AuthorizationRedirect::class)]
#[CoversClass(AuthorizationCodeResult::class)]
#[CoversClass(Pkce::class)]
#[CoversClass(IssuerIdentification::class)]
#[CoversClass(TokenEndpoint::class)]
final class AuthorizationCodeFlowTest extends TestCase
{
    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
    }

    #[Test]
    public function authorizationDetailsAreRequestedIfTheServerSupportsTheirTypes(): void
    {
        $details = \Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails::of(['type' => 'payment_initiation']);
        $flow = new AuthorizationCodeFlow(TestClients::context($this->test, TestClients::configuration(['authorization_details_types_supported' => ['payment_initiation']])));

        $query = $this->query($flow->start(new AuthorizationRequest()->withAuthorizationDetails($details))->url);
        self::assertSame('[{"type":"payment_initiation"}]', $query['authorization_details']);

        $flow = new AuthorizationCodeFlow(TestClients::context($this->test, TestClients::configuration(['authorization_details_types_supported' => ['account_information']])));
        $this->expectException(\Sritterkh\OAuth\Exception\ProviderIncompatibleException::class);
        $flow->start(new AuthorizationRequest()->withAuthorizationDetails($details));
    }

    #[Test]
    public function startBuildsTheAuthorizationRequest(): void
    {
        $redirect = $this->flow()->start(new AuthorizationRequest()->withParameter('login_hint', 'alice@example.org'));

        $query = $this->query($redirect->url);
        self::assertStringStartsWith(TestClients::ISSUER . '/authorize?', $redirect->url);
        self::assertSame('code', $query['response_type']);
        self::assertSame(TestClients::CLIENT_ID, $query['client_id']);
        self::assertSame(TestClients::REDIRECT_URI, $query['redirect_uri']);
        self::assertSame('api offline_access', $query['scope']);
        self::assertSame('alice@example.org', $query['login_hint']);
        self::assertSame(43, \strlen($query['state']));
        self::assertSame('S256', $query['code_challenge_method']);

        $transaction = $redirect->transaction;
        self::assertSame($query['state'], $transaction->state);
        self::assertSame(Base64Url::encode(hash('sha256', (string) $transaction->string(Pkce::VERIFIER), true)), $query['code_challenge']);
        self::assertSame(TestClients::ISSUER, $transaction->issuer);
        self::assertSame('test', $transaction->clientName);
        self::assertSame(['api', 'offline_access'], $transaction->scopes);
        self::assertEquals($this->test->clock->now(), $transaction->createdAt);
        self::assertEquals($this->test->clock->now()->modify('+600 seconds'), $transaction->expiresAt);
    }

    #[Test]
    public function everyStartUsesFreshSecrets(): void
    {
        $first = $this->flow()->start()->transaction;
        $second = $this->flow()->start()->transaction;

        self::assertNotSame($first->state, $second->state);
        self::assertNotSame($first->string(Pkce::VERIFIER), $second->string(Pkce::VERIFIER));
    }

    #[Test]
    public function requestedScopesAndRedirectUrisOverrideTheDefaults(): void
    {
        $configuration = TestClients::configuration(customize: static fn(ClientConfigurationBuilder $b) => $b->redirectUri('https://rp.example/other'));
        $redirect = $this->flow($configuration)->start(new AuthorizationRequest()->withScopes('read')->withRedirectUri('https://rp.example/other'));

        $query = $this->query($redirect->url);
        self::assertSame('read', $query['scope']);
        self::assertSame('https://rp.example/other', $query['redirect_uri']);
    }

    #[Test]
    public function withoutScopesNoScopeParameterIsSent(): void
    {
        $redirect = $this->flow()->start(new AuthorizationRequest([]));

        self::assertArrayNotHasKey('scope', $this->query($redirect->url));
    }

    #[Test]
    public function existingQueryParametersOfTheEndpointArePreserved(): void
    {
        $redirect = $this->flow(TestClients::configuration(['authorization_endpoint' => TestClients::ISSUER . '/authorize?tenant=a']))->start();

        self::assertStringStartsWith(TestClients::ISSUER . '/authorize?tenant=a&response_type=code', $redirect->url);
    }

    #[Test]
    public function unknownRedirectUrisAreRejected(): void
    {
        $this->expectException(ConfigurationException::class);

        $this->flow()->start(new AuthorizationRequest()->withRedirectUri('https://evil.example/callback'));
    }

    #[Test]
    public function aServerWithoutAuthorizationEndpointIsIncompatible(): void
    {
        $this->expectException(ProviderIncompatibleException::class);

        $this->flow(TestClients::configuration(['authorization_endpoint' => null]))->start();
    }

    #[Test]
    public function pkceIsSentEvenIfTheServerDoesNotAdvertiseIt(): void
    {
        $redirect = $this->flow(TestClients::configuration(['code_challenge_methods_supported' => null]))->start();

        self::assertSame('S256', $this->query($redirect->url)['code_challenge_method']);
    }

    #[Test]
    public function theLegacyProfileSkipsPkceIfTheServerSupportsNoAllowedMethod(): void
    {
        $legacy = static fn(ClientConfigurationBuilder $b) => $b->profile(Profiles::legacy());
        $redirect = $this->flow(TestClients::configuration(['code_challenge_methods_supported' => ['plain']], $legacy))->start();

        self::assertArrayNotHasKey('code_challenge', $this->query($redirect->url));
        self::assertNull($redirect->transaction->string(Pkce::VERIFIER));
    }

    #[Test]
    public function plainPkceCanBeAllowedExplicitlyInTheLegacyProfile(): void
    {
        $legacy = static fn(ClientConfigurationBuilder $b) => $b->profile(Profiles::legacy())->setting(Setting::PkceMethods, ['S256', 'plain']);
        $redirect = $this->flow(TestClients::configuration(['code_challenge_methods_supported' => ['plain']], $legacy))->start();

        $query = $this->query($redirect->url);
        self::assertSame('plain', $query['code_challenge_method']);
        self::assertSame($redirect->transaction->string(Pkce::VERIFIER), $query['code_challenge']);
    }

    #[Test]
    public function completeRedeemsTheCode(): void
    {
        $store = new InMemoryTransactionStore();
        $redirect = $this->flow()->start();
        $store->save($redirect->transaction);
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer', 'expires_in' => 300, 'refresh_token' => 'rt']);

        $result = $this->flow()->complete($this->callbackRequest(['code' => 'the-code', 'state' => $redirect->transaction->state, 'iss' => TestClients::ISSUER]), $store);

        self::assertSame('at', $result->tokens->accessToken);
        self::assertSame(['api', 'offline_access'], $result->tokens->scopes);
        self::assertSame($redirect->transaction, $result->transaction);
        self::assertSame([
            'grant_type' => 'authorization_code',
            'code' => 'the-code',
            'redirect_uri' => TestClients::REDIRECT_URI,
            'code_verifier' => (string) $redirect->transaction->string(Pkce::VERIFIER),
        ], $this->test->http->lastFormParameters());
        self::assertSame('Basic ' . base64_encode(TestClients::CLIENT_ID . ':' . TestClients::SECRET), $this->test->http->lastRequest()->getHeaderLine('Authorization'));
        self::assertNull($store->take($redirect->transaction->state), 'the transaction is consumed');
    }

    #[Test]
    public function formPostResponsesAreSupported(): void
    {
        $transaction = $this->flow()->start()->transaction;
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer']);
        $request = new ServerRequest('POST', TestClients::REDIRECT_URI)->withParsedBody(['code' => 'c', 'state' => $transaction->state, 'extra' => ['ignored']]);

        self::assertSame('at', $this->flow()->completeWithTransaction($request, $transaction)->tokens->accessToken);
    }

    #[Test]
    public function formPostBodiesAreParsedIfTheFrameworkDidNot(): void
    {
        $transaction = $this->flow()->start()->transaction;
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer']);
        $request = new ServerRequest('POST', TestClients::REDIRECT_URI, ['Content-Type' => 'application/x-www-form-urlencoded'], http_build_query(['code' => 'c', 'state' => $transaction->state]));

        self::assertSame('at', $this->flow()->completeWithTransaction($request, $transaction)->tokens->accessToken);
    }

    #[Test]
    public function unknownStatesAreRejected(): void
    {
        $this->expectException(TransactionException::class);

        $this->flow()->complete($this->callbackRequest(['code' => 'c', 'state' => 'unknown']), new InMemoryTransactionStore());
    }

    #[Test]
    public function aMissingStateIsRejected(): void
    {
        $this->expectException(TransactionException::class);

        $this->flow()->complete($this->callbackRequest(['code' => 'c']), new InMemoryTransactionStore());
    }

    #[Test]
    public function aStateMismatchIsRejected(): void
    {
        $transaction = $this->flow()->start()->transaction;

        $this->expectException(TransactionException::class);

        $this->flow()->completeWithTransaction(['code' => 'c', 'state' => 'other'], $transaction);
    }

    #[Test]
    public function transactionsOfOtherClientsAreRejected(): void
    {
        $other = ClientConfiguration::builder('other')->metadata(\Sritterkh\OAuth\Metadata\AuthorizationServerMetadata::fromArray(TestClients::metadataArray()))->clientId('c')->redirectUri(TestClients::REDIRECT_URI)->build();
        $transaction = $this->flow($other)->start()->transaction;

        $this->expectException(TransactionException::class);

        $this->flow()->completeWithTransaction(['code' => 'c', 'state' => $transaction->state], $transaction);
    }

    #[Test]
    public function expiredTransactionsAreRejected(): void
    {
        $transaction = $this->flow()->start()->transaction;
        $this->test->clock->advance('+600 seconds');

        $this->expectException(TransactionException::class);
        $this->expectExceptionMessage('expired');

        $this->flow()->completeWithTransaction(['code' => 'c', 'state' => $transaction->state], $transaction);
    }

    #[Test]
    public function aWrongIssuerIsRejectedEvenForErrorResponses(): void
    {
        $transaction = $this->flow()->start()->transaction;

        $this->expectException(IssuerMismatchException::class);

        $this->flow()->completeWithTransaction(['error' => 'access_denied', 'state' => $transaction->state, 'iss' => 'https://attacker.example'], $transaction);
    }

    #[Test]
    public function theIssuerIsRequiredIfTheServerAdvertisesIt(): void
    {
        $configuration = TestClients::configuration(['authorization_response_iss_parameter_supported' => true]);
        $transaction = $this->flow($configuration)->start()->transaction;

        $this->expectException(IssuerMismatchException::class);
        $this->expectExceptionMessage('does not contain the required issuer');

        $this->flow($configuration)->completeWithTransaction(['code' => 'c', 'state' => $transaction->state], $transaction);
    }

    #[Test]
    public function theIssuerIsRequiredIfTheProfileDemandsIt(): void
    {
        $configuration = TestClients::configuration(
            ['authorization_response_iss_parameter_supported' => true],
            static fn(ClientConfigurationBuilder $b) => $b->setting(Setting::RequireIssuerParameter, true),
        );
        $transaction = $this->flow($configuration)->start()->transaction;
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer']);

        $result = $this->flow($configuration)->completeWithTransaction(['code' => 'c', 'state' => $transaction->state, 'iss' => TestClients::ISSUER], $transaction);

        self::assertSame('at', $result->tokens->accessToken);
    }

    #[Test]
    public function errorResponsesBecomeProtocolErrors(): void
    {
        $transaction = $this->flow()->start()->transaction;

        $this->expectException(AccessDeniedException::class);

        $this->flow()->completeWithTransaction(['error' => 'access_denied', 'error_description' => 'User cancelled', 'state' => $transaction->state], $transaction);
    }

    #[Test]
    public function responsesWithoutCodeAreInvalid(): void
    {
        $transaction = $this->flow()->start()->transaction;

        $this->expectException(InvalidResponseException::class);

        $this->flow()->completeWithTransaction(['state' => $transaction->state], $transaction);
    }

    #[Test]
    public function aServerWithoutTokenEndpointIsIncompatible(): void
    {
        $configuration = TestClients::configuration(['token_endpoint' => null]);
        $transaction = $this->flow($configuration)->start()->transaction;

        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('no token endpoint');

        $this->flow($configuration)->completeWithTransaction(['code' => 'c', 'state' => $transaction->state], $transaction);
    }

    private function flow(?ClientConfiguration $configuration = null): AuthorizationCodeFlow
    {
        return new AuthorizationCodeFlow(TestClients::context($this->test, $configuration));
    }

    /**
     * @param array<string, string> $parameters
     */
    private function callbackRequest(array $parameters): ServerRequest
    {
        return new ServerRequest('GET', TestClients::REDIRECT_URI . '?' . http_build_query($parameters))->withQueryParams($parameters);
    }

    /**
     * @return array<string, string>
     */
    private function query(string $url): array
    {
        parse_str((string) parse_url($url, \PHP_URL_QUERY), $query);

        /** @var array<string, string> $query */
        return $query;
    }
}
