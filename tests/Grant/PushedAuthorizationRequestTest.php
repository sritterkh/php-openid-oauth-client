<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Grant;

use Closure;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\OAuthErrorException;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationCodeFlow;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationRequest;
use Sritterkh\OAuth\Grant\AuthorizationCode\Pkce;
use Sritterkh\OAuth\Grant\AuthorizationCode\PushedAuthorizationRequestTransport;
use Sritterkh\OAuth\Pipeline\Pipeline;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Security\NegotiatedSecurity;
use Sritterkh\OAuth\Security\SecurityNegotiator;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

#[CoversClass(PushedAuthorizationRequestTransport::class)]
#[CoversClass(SecurityNegotiator::class)]
#[CoversClass(NegotiatedSecurity::class)]
#[CoversClass(Pipeline::class)]
final class PushedAuthorizationRequestTest extends TestCase
{
    private const PAR_ENDPOINT = TestClients::ISSUER . '/par';
    private const REQUEST_URI = 'urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c';

    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
    }

    /**
     * RFC 9126, sections 2.1 and 4.
     */
    #[Test]
    public function parametersArePushedAndOnlyTheReferenceGoesThroughTheBrowser(): void
    {
        $this->test->http->queueResponse(201, ['request_uri' => self::REQUEST_URI, 'expires_in' => 60]);

        $redirect = $this->flow()->start(new AuthorizationRequest()->withParameter('login_hint', 'alice'));

        $pushed = $this->test->http->lastFormParameters();
        self::assertSame(self::PAR_ENDPOINT, (string) $this->test->http->lastRequest()->getUri());
        self::assertStringStartsWith('Basic ', $this->test->http->lastRequest()->getHeaderLine('Authorization'));
        self::assertSame('code', $pushed['response_type']);
        self::assertSame(TestClients::CLIENT_ID, $pushed['client_id']);
        self::assertSame(TestClients::REDIRECT_URI, $pushed['redirect_uri']);
        self::assertSame($redirect->transaction->state, $pushed['state']);
        self::assertSame('S256', $pushed['code_challenge_method']);
        self::assertSame('alice', $pushed['login_hint']);
        self::assertNotNull($redirect->transaction->string(Pkce::VERIFIER));
        self::assertSame(
            TestClients::ISSUER . '/authorize?client_id=' . TestClients::CLIENT_ID . '&request_uri=' . rawurlencode(self::REQUEST_URI),
            $redirect->url,
        );
    }

    #[Test]
    public function parCanBeDisabled(): void
    {
        $redirect = $this->flow(static fn(ClientConfigurationBuilder $b) => $b->setting(Setting::PushedAuthorizationRequests, false))->start();

        self::assertStringContainsString('code_challenge=', $redirect->url);
        self::assertSame([], $this->test->http->requests);
    }

    #[Test]
    public function aServerRequiringParGetsItEvenIfDisabled(): void
    {
        $this->test->http->queueResponse(201, ['request_uri' => self::REQUEST_URI, 'expires_in' => 60]);

        $redirect = $this->flow(
            static fn(ClientConfigurationBuilder $b) => $b->setting(Setting::PushedAuthorizationRequests, false),
            ['require_pushed_authorization_requests' => true],
        )->start();

        self::assertStringContainsString('request_uri=', $redirect->url);
    }

    #[Test]
    public function withoutParEndpointTheQueryIsUsed(): void
    {
        self::assertStringContainsString('code_challenge=', $this->flow(metadata: ['pushed_authorization_request_endpoint' => null])->start()->url);
    }

    #[Test]
    public function requiredParNeedsAServerSupportingIt(): void
    {
        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('no PAR endpoint');

        $this->flow(static fn(ClientConfigurationBuilder $b) => $b->setting(Setting::RequirePushedAuthorizationRequests, true), ['pushed_authorization_request_endpoint' => null])->start();
    }

    #[Test]
    public function requiredParCannotBeDisabled(): void
    {
        $this->expectException(ProfileViolationException::class);
        $this->expectExceptionMessage('cannot be disabled');

        TestClients::configuration(customize: static fn(ClientConfigurationBuilder $b) => $b
            ->setting(Setting::RequirePushedAuthorizationRequests, true)
            ->setting(Setting::PushedAuthorizationRequests, false));
    }

    #[Test]
    public function errorResponsesOfTheParEndpointAreProtocolErrors(): void
    {
        $this->test->http->queueResponse(400, ['error' => 'invalid_request', 'error_description' => 'Invalid scope']);

        $this->expectException(OAuthErrorException::class);
        $this->expectExceptionMessage('pushed authorization request endpoint returned the error "invalid_request"');

        $this->flow()->start();
    }

    /**
     * @param array<string, mixed> $response
     */
    #[Test]
    #[TestWith([['expires_in' => 60]])]
    #[TestWith([['request_uri' => '', 'expires_in' => 60]])]
    #[TestWith([['request_uri' => self::REQUEST_URI]])]
    #[TestWith([['request_uri' => self::REQUEST_URI, 'expires_in' => 0]])]
    #[TestWith([['request_uri' => self::REQUEST_URI, 'expires_in' => '60']])]
    public function invalidParResponsesAreRejected(array $response): void
    {
        $this->test->http->queueResponse(201, $response);

        $this->expectException(InvalidResponseException::class);

        $this->flow()->start();
    }

    #[Test]
    public function theNegotiationReportsPar(): void
    {
        $context = TestClients::context($this->test, $this->configuration());

        self::assertTrue($context->negotiated()->pushedAuthorizationRequests);
        self::assertTrue($context->negotiated()->describe()['pushed_authorization_requests']);
        self::assertInstanceOf(PushedAuthorizationRequestTransport::class, $context->pipeline()->authorizationRequestTransport());
    }

    /**
     * @param (Closure(ClientConfigurationBuilder): mixed)|null $customize
     * @param array<string, mixed>                              $metadata
     */
    private function flow(?Closure $customize = null, array $metadata = []): AuthorizationCodeFlow
    {
        return new AuthorizationCodeFlow(TestClients::context($this->test, $this->configuration($customize, $metadata)));
    }

    /**
     * @param (Closure(ClientConfigurationBuilder): mixed)|null $customize
     * @param array<string, mixed>                              $metadata
     */
    private function configuration(?Closure $customize = null, array $metadata = []): ClientConfiguration
    {
        return TestClients::configuration($metadata + ['pushed_authorization_request_endpoint' => self::PAR_ENDPOINT], $customize);
    }
}
