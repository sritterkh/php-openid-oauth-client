<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Tests\Revocation;

use Authwerk\OAuth\Exception\OAuthErrorException;
use Authwerk\OAuth\Exception\ProviderIncompatibleException;
use Authwerk\OAuth\Exception\TransportException;
use Authwerk\OAuth\Revocation\TokenRevoker;
use Authwerk\OAuth\Tests\Fixtures\TestClients;
use Authwerk\OAuth\Tests\Fixtures\TestEnvironment;
use Authwerk\OAuth\Token\TokenSet;
use Authwerk\OAuth\Token\TokenTypeHint;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(TokenRevoker::class)]
#[CoversClass(TokenTypeHint::class)]
final class TokenRevokerTest extends TestCase
{
    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
    }

    #[Test]
    public function itRevokesWithClientAuthenticationAndHint(): void
    {
        $this->test->http->queueResponse(200, '');

        $this->revoker()->revoke('the-token', TokenTypeHint::AccessToken);

        $request = $this->test->http->lastRequest();
        self::assertSame(TestClients::ISSUER . '/revoke', (string) $request->getUri());
        self::assertSame('application/x-www-form-urlencoded', $request->getHeaderLine('Content-Type'));
        self::assertStringStartsWith('Basic ', $request->getHeaderLine('Authorization'));
        self::assertSame(['token' => 'the-token', 'token_type_hint' => 'access_token'], $this->test->http->lastFormParameters());
    }

    #[Test]
    public function theHintIsOptional(): void
    {
        $this->test->http->queueResponse(200, '');

        $this->revoker()->revoke('the-token');

        self::assertSame(['token' => 'the-token'], $this->test->http->lastFormParameters());
    }

    #[Test]
    public function tokenSetsAreRevokedViaTheirRefreshToken(): void
    {
        $this->test->http->queueResponse(200, '')->queueResponse(200, '');

        $this->revoker()->revokeTokenSet(new TokenSet('at', 'Bearer', null, 'rt'));
        self::assertSame(['token' => 'rt', 'token_type_hint' => 'refresh_token'], $this->test->http->lastFormParameters());

        $this->revoker()->revokeTokenSet(new TokenSet('at', 'Bearer'));
        self::assertSame(['token' => 'at', 'token_type_hint' => 'access_token'], $this->test->http->lastFormParameters());
    }

    #[Test]
    public function errorResponsesAreReported(): void
    {
        $this->test->http->queueResponse(400, ['error' => 'unsupported_token_type']);

        $this->expectException(OAuthErrorException::class);

        $this->revoker()->revoke('t');
    }

    #[Test]
    public function unavailableServersAreTransportErrors(): void
    {
        $this->test->http->queueResponse(503, '', ['Retry-After' => '30']);

        $this->expectException(TransportException::class);

        $this->revoker()->revoke('t');
    }

    #[Test]
    public function aServerWithoutRevocationEndpointIsIncompatible(): void
    {
        $this->expectException(ProviderIncompatibleException::class);

        (new TokenRevoker(TestClients::context($this->test, TestClients::configuration(['revocation_endpoint' => null]))))->revoke('t');
    }

    private function revoker(): TokenRevoker
    {
        return new TokenRevoker(TestClients::context($this->test));
    }
}
