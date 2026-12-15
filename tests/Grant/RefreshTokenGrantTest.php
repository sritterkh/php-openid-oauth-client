<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Grant;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Exception\InvalidGrantException;
use Sritterkh\OAuth\Grant\RefreshTokenGrant;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;
use Sritterkh\OAuth\Token\TokenSet;

#[CoversClass(RefreshTokenGrant::class)]
final class RefreshTokenGrantTest extends TestCase
{
    private TestEnvironment $test;
    private RefreshTokenGrant $grant;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
        $this->grant = new RefreshTokenGrant(TestClients::context($this->test));
    }

    #[Test]
    public function itRefreshesAndKeepsTheRefreshTokenIfNoNewOneIsIssued(): void
    {
        $this->test->http->queueResponse(200, ['access_token' => 'at2', 'token_type' => 'Bearer', 'expires_in' => 60]);

        $tokens = $this->grant->refresh(new TokenSet('at1', 'Bearer', null, 'rt1', ['api']));

        self::assertSame('at2', $tokens->accessToken);
        self::assertSame('rt1', $tokens->refreshToken);
        self::assertSame(['api'], $tokens->scopes);
        self::assertSame(['grant_type' => 'refresh_token', 'refresh_token' => 'rt1'], $this->test->http->lastFormParameters());
        self::assertStringStartsWith('Basic ', $this->test->http->lastRequest()->getHeaderLine('Authorization'));
    }

    #[Test]
    public function rotatedRefreshTokensReplaceTheOldOne(): void
    {
        $this->test->http->queueResponse(200, ['access_token' => 'at2', 'token_type' => 'Bearer', 'refresh_token' => 'rt2']);

        self::assertSame('rt2', $this->grant->refresh(new TokenSet('at1', 'Bearer', null, 'rt1'))->refreshToken);
    }

    #[Test]
    public function scopesCanBeNarrowed(): void
    {
        $this->test->http->queueResponse(200, ['access_token' => 'at2', 'token_type' => 'Bearer']);

        $tokens = $this->grant->refreshToken('rt1', ['api.read']);

        self::assertSame('api.read', $this->test->http->lastFormParameters()['scope']);
        self::assertSame(['api.read'], $tokens->scopes);
    }

    #[Test]
    public function aTokenSetWithoutRefreshTokenCannotBeRefreshed(): void
    {
        $this->expectException(InvalidArgumentException::class);

        $this->grant->refresh(new TokenSet('at', 'Bearer'));
    }

    #[Test]
    public function revokedRefreshTokensRaiseInvalidGrant(): void
    {
        $this->test->http->queueResponse(400, ['error' => 'invalid_grant']);

        $this->expectException(InvalidGrantException::class);

        $this->grant->refreshToken('revoked');
    }
}
