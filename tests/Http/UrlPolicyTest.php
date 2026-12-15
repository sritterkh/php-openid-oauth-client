<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Http;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Http\SystemClock;
use Sritterkh\OAuth\Http\UrlPolicy;

#[CoversClass(UrlPolicy::class)]
#[CoversClass(SystemClock::class)]
final class UrlPolicyTest extends TestCase
{
    #[Test]
    #[TestWith(['https://op.example', true, true])]
    #[TestWith(['https://op.example/path?query=1', true, true])]
    #[TestWith(['HTTPS://op.example', true, true])]
    #[TestWith(['http://op.example', true, false])]
    #[TestWith(['http://op.example', false, true])]
    #[TestWith(['http://localhost:8080/cb', true, true])]
    #[TestWith(['http://127.0.0.1/cb', true, true])]
    #[TestWith(['http://[::1]:8080/cb', true, true])]
    #[TestWith(['http://localhost.evil.example/cb', true, false])]
    #[TestWith(['https://op.example/#fragment', true, false])]
    #[TestWith(['https://user:pass@op.example', true, false])]
    #[TestWith(['ftp://op.example', false, false])]
    #[TestWith(['com.example.app:/callback', false, false])]
    #[TestWith(['/relative', false, false])]
    #[TestWith(['https://', false, false])]
    #[TestWith(['', false, false])]
    public function itChecksUrls(string $url, bool $requireHttps, bool $expected): void
    {
        self::assertSame($expected, UrlPolicy::isSecure($url, $requireHttps));
    }

    #[Test]
    public function itAppendsQueryParameters(): void
    {
        self::assertSame('https://op.example/auth?a=b%20c&d=e', UrlPolicy::withQuery('https://op.example/auth', ['a' => 'b c', 'd' => 'e']));
        self::assertSame('https://op.example/auth?tenant=x&a=b', UrlPolicy::withQuery('https://op.example/auth?tenant=x', ['a' => 'b']));
        self::assertSame('https://op.example/auth', UrlPolicy::withQuery('https://op.example/auth', []));
    }

    #[Test]
    public function theSystemClockReturnsUtc(): void
    {
        $now = new SystemClock()->now();

        self::assertSame('UTC', $now->getTimezone()->getName());
        self::assertEqualsWithDelta(time(), $now->getTimestamp(), 2);
    }
}
