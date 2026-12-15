<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Introspection;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Introspection\IntrospectionResult;
use Sritterkh\OAuth\Introspection\TokenIntrospector;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;
use Sritterkh\OAuth\Token\TokenTypeHint;

#[CoversClass(TokenIntrospector::class)]
#[CoversClass(IntrospectionResult::class)]
final class TokenIntrospectorTest extends TestCase
{
    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
    }

    /**
     * RFC 7662, section 2.2.
     */
    #[Test]
    public function itIntrospectsTheRfc7662Example(): void
    {
        $this->test->http->queueResponse(200, [
            'active' => true,
            'client_id' => 'l238j323ds-23ij4',
            'username' => 'jdoe',
            'scope' => 'read write dolphin',
            'sub' => 'Z5O3upPC88QrAjx00dis',
            'aud' => 'https://protected.example.net/resource',
            'iss' => 'https://server.example.com/',
            'exp' => 1419356238,
            'iat' => 1419350238,
            'extension_field' => 'twenty-seven',
            'token_type' => 'Bearer',
        ]);

        $result = $this->introspector()->introspect('mF_9.B5f-4.1JqM', TokenTypeHint::AccessToken);

        self::assertTrue($result->active);
        self::assertSame(['read', 'write', 'dolphin'], $result->scopes());
        self::assertSame('l238j323ds-23ij4', $result->clientId());
        self::assertSame('jdoe', $result->username());
        self::assertSame('Z5O3upPC88QrAjx00dis', $result->subject());
        self::assertSame('https://server.example.com/', $result->issuer());
        self::assertSame('Bearer', $result->tokenType());
        self::assertSame(['https://protected.example.net/resource'], $result->audience());
        self::assertSame(1419356238, $result->expiresAt()?->getTimestamp());
        self::assertSame('twenty-seven', $result->claim('extension_field'));
        self::assertTrue($result->isActive(new DateTimeImmutable('@1419356000')));
        self::assertFalse($result->isActive(new DateTimeImmutable('@1419356238')), 'expired tokens are inactive regardless of the server');
        self::assertSame(['token' => 'mF_9.B5f-4.1JqM', 'token_type_hint' => 'access_token'], $this->test->http->lastFormParameters());
        self::assertStringStartsWith('Basic ', $this->test->http->lastRequest()->getHeaderLine('Authorization'));
    }

    #[Test]
    public function inactiveTokensHaveNoFurtherInformation(): void
    {
        $this->test->http->queueResponse(200, ['active' => false]);

        $result = $this->introspector()->introspect('t');

        self::assertFalse($result->isActive(new DateTimeImmutable()));
        self::assertSame([], $result->scopes());
        self::assertSame([], $result->audience());
        self::assertNull($result->expiresAt());
        self::assertSame(['token' => 't'], $this->test->http->lastFormParameters());
    }

    #[Test]
    public function audienceListsAndNotBeforeAreHandled(): void
    {
        $result = new IntrospectionResult(true, ['aud' => ['a', 1, 'b'], 'nbf' => 100]);

        self::assertSame(['a', 'b'], $result->audience());
        self::assertFalse($result->isActive(new DateTimeImmutable('@99')));
        self::assertTrue($result->isActive(new DateTimeImmutable('@100')));
    }

    #[Test]
    public function responsesWithoutActiveFlagAreInvalid(): void
    {
        $this->test->http->queueResponse(200, ['active' => 'true']);

        $this->expectException(InvalidResponseException::class);

        $this->introspector()->introspect('t');
    }

    #[Test]
    public function aServerWithoutIntrospectionEndpointIsIncompatible(): void
    {
        $this->expectException(ProviderIncompatibleException::class);

        new TokenIntrospector(TestClients::context($this->test, TestClients::configuration(['introspection_endpoint' => null])))->introspect('t');
    }

    private function introspector(): TokenIntrospector
    {
        return new TokenIntrospector(TestClients::context($this->test));
    }
}
