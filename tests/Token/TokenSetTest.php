<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Tests\Token;

use Authwerk\OAuth\Exception\InvalidResponseException;
use Authwerk\OAuth\Token\TokenSet;
use DateTimeImmutable;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(TokenSet::class)]
final class TokenSetTest extends TestCase
{
    private DateTimeImmutable $now;

    protected function setUp(): void
    {
        $this->now = new DateTimeImmutable('2026-12-14 12:00:00 UTC');
    }

    #[Test]
    public function itParsesTheRfc6749Example(): void
    {
        $tokens = TokenSet::fromResponse([
            'access_token' => '2YotnFZFEjr1zCsicMWpAA',
            'token_type' => 'example',
            'expires_in' => 3600,
            'refresh_token' => 'tGzv3JOkF0XG5Qx2TlKWIA',
            'example_parameter' => 'example_value',
        ], $this->now, ['api']);

        self::assertSame('2YotnFZFEjr1zCsicMWpAA', $tokens->accessToken);
        self::assertSame('example', $tokens->tokenType);
        self::assertFalse($tokens->isBearer());
        self::assertEquals($this->now->modify('+3600 seconds'), $tokens->expiresAt);
        self::assertSame('tGzv3JOkF0XG5Qx2TlKWIA', $tokens->refreshToken);
        self::assertSame(['api'], $tokens->scopes, 'the requested scopes apply if "scope" is absent');
        self::assertSame('example_value', $tokens->parameter('example_parameter'));
        self::assertNull($tokens->parameter('id_token'));
    }

    #[Test]
    public function grantedScopesAndNumericStringsAreHandled(): void
    {
        $tokens = TokenSet::fromResponse(['access_token' => 'at', 'token_type' => 'bearer', 'expires_in' => '60', 'scope' => 'read  write'], $this->now, ['read', 'write', 'admin']);

        self::assertTrue($tokens->isBearer());
        self::assertSame(['read', 'write'], $tokens->scopes);
        self::assertTrue($tokens->hasScope('write'));
        self::assertFalse($tokens->hasScope('admin'));
        self::assertEquals($this->now->modify('+60 seconds'), $tokens->expiresAt);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string}>
     */
    public static function invalidResponses(): iterable
    {
        yield 'no access token' => [['token_type' => 'Bearer'], '"access_token"'];
        yield 'empty access token' => [['access_token' => '', 'token_type' => 'Bearer'], '"access_token"'];
        yield 'no token type' => [['access_token' => 'at'], '"token_type"'];
        yield 'negative expires_in' => [['access_token' => 'at', 'token_type' => 'Bearer', 'expires_in' => -1], '"expires_in"'];
        yield 'float expires_in' => [['access_token' => 'at', 'token_type' => 'Bearer', 'expires_in' => 1.5], '"expires_in"'];
        yield 'non-numeric expires_in' => [['access_token' => 'at', 'token_type' => 'Bearer', 'expires_in' => '1h'], '"expires_in"'];
        yield 'empty refresh token' => [['access_token' => 'at', 'token_type' => 'Bearer', 'refresh_token' => ''], '"refresh_token"'];
        yield 'scope as array' => [['access_token' => 'at', 'token_type' => 'Bearer', 'scope' => ['api']], '"scope"'];
    }

    /**
     * @param array<string, mixed> $response
     */
    #[Test]
    #[DataProvider('invalidResponses')]
    public function invalidResponsesAreRejected(array $response, string $message): void
    {
        $this->expectException(InvalidResponseException::class);
        $this->expectExceptionMessage($message);

        TokenSet::fromResponse($response, $this->now);
    }

    #[Test]
    public function expiryConsidersTheLeeway(): void
    {
        $tokens = new TokenSet('at', 'Bearer', $this->now->modify('+60 seconds'));

        self::assertFalse($tokens->isExpired($this->now));
        self::assertTrue($tokens->isExpired($this->now, 60));
        self::assertTrue($tokens->isExpired($this->now->modify('+60 seconds')));
        self::assertFalse((new TokenSet('at', 'Bearer'))->isExpired($this->now->modify('+10 years')));
    }

    #[Test]
    public function refreshesKeepRefreshTokenAndScopesIfOmitted(): void
    {
        $original = new TokenSet('at1', 'Bearer', null, 'rt1', ['api']);

        $kept = $original->withRefreshed(new TokenSet('at2', 'Bearer'));
        $rotated = $original->withRefreshed(new TokenSet('at3', 'Bearer', null, 'rt2', ['api.read']));

        self::assertSame('at2', $kept->accessToken);
        self::assertSame('rt1', $kept->refreshToken);
        self::assertSame(['api'], $kept->scopes);
        self::assertSame('rt2', $rotated->refreshToken);
        self::assertSame(['api.read'], $rotated->scopes);
    }

    #[Test]
    public function tokenSetsRoundTripThroughArrays(): void
    {
        $tokens = new TokenSet('at', 'Bearer', $this->now, 'rt', ['api'], ['id_token' => 'x']);

        $decoded = json_decode((string) json_encode($tokens->toArray()), true);
        self::assertIsArray($decoded);
        self::assertEquals($tokens, TokenSet::fromArray($decoded));
        self::assertEquals(new TokenSet('at', 'Bearer'), TokenSet::fromArray((new TokenSet('at', 'Bearer'))->toArray()));
    }

    #[Test]
    public function invalidSerializedDataIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);

        TokenSet::fromArray(['access_token' => 'at', 'token_type' => 'Bearer', 'expires_at' => '2026']);
    }

    #[Test]
    public function tokensAreNotPrintedInDebugOutput(): void
    {
        $dump = print_r(new TokenSet('secret-access', 'Bearer', $this->now, 'secret-refresh'), true);

        self::assertStringNotContainsString('secret-access', $dump);
        self::assertStringNotContainsString('secret-refresh', $dump);
        self::assertStringContainsString('2026-12-14T12:00:00', $dump);
        self::assertNull((new TokenSet('a', 'Bearer'))->__debugInfo()['refreshToken']);
    }
}
