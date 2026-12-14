<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Tests\Bearer;

use Authwerk\OAuth\Bearer\BearerTokenUsage;
use Authwerk\OAuth\Token\TokenSet;
use InvalidArgumentException;
use Nyholm\Psr7\Request;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[CoversClass(BearerTokenUsage::class)]
final class BearerTokenUsageTest extends TestCase
{
    #[Test]
    public function itAddsTheAuthorizationHeader(): void
    {
        $usage = new BearerTokenUsage();
        $request = new Request('GET', 'https://api.example/resource');

        self::assertSame('Bearer mF_9.B5f-4.1JqM', $usage->authorize($request, 'mF_9.B5f-4.1JqM')->getHeaderLine('Authorization'));
        self::assertSame('Bearer abc+/==', $usage->authorize($request, new TokenSet('abc+/==', 'bearer'))->getHeaderLine('Authorization'));
        self::assertSame('', $request->getHeaderLine('Authorization'), 'the original request is not modified');
    }

    #[Test]
    public function tokensOfOtherTypesAreNotSentAsBearerTokens(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('"DPoP"');

        (new BearerTokenUsage())->authorize(new Request('GET', 'https://api.example'), new TokenSet('abc', 'DPoP'));
    }

    #[Test]
    #[TestWith(["abc\r\nX-Injected: 1"])]
    #[TestWith(['abc def'])]
    #[TestWith(['=abc'])]
    #[TestWith([''])]
    public function malformedTokensAreRejected(string $token): void
    {
        $this->expectException(InvalidArgumentException::class);

        (new BearerTokenUsage())->authorize(new Request('GET', 'https://api.example'), $token);
    }
}
