<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Tests\Metadata;

use Authwerk\OAuth\Exception\MetadataException;
use Authwerk\OAuth\Exception\TransportException;
use Authwerk\OAuth\Metadata\AuthorizationServerMetadata;
use Authwerk\OAuth\Metadata\DiscoveryMetadataResolver;
use Authwerk\OAuth\Metadata\DiscoveryMode;
use Authwerk\OAuth\Metadata\StaticMetadataResolver;
use Authwerk\OAuth\Tests\Fixtures\TestEnvironment;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[CoversClass(DiscoveryMetadataResolver::class)]
#[CoversClass(DiscoveryMode::class)]
#[CoversClass(StaticMetadataResolver::class)]
final class DiscoveryMetadataResolverTest extends TestCase
{
    private const ISSUER = 'https://op.example/realms/main';

    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
    }

    /**
     * RFC 8414, section 3.1 and OpenID Connect Discovery 1.0, section 4.1.
     */
    #[Test]
    #[TestWith(['https://example.com', 'https://example.com/.well-known/oauth-authorization-server', 'https://example.com/.well-known/openid-configuration'])]
    #[TestWith(['https://example.com/', 'https://example.com/.well-known/oauth-authorization-server', 'https://example.com/.well-known/openid-configuration'])]
    #[TestWith(['https://example.com/issuer1', 'https://example.com/.well-known/oauth-authorization-server/issuer1', 'https://example.com/issuer1/.well-known/openid-configuration'])]
    #[TestWith(['https://example.com:8443/t/a', 'https://example.com:8443/.well-known/oauth-authorization-server/t/a', 'https://example.com:8443/t/a/.well-known/openid-configuration'])]
    public function itBuildsTheWellKnownUrls(string $issuer, string $oauth, string $openId): void
    {
        self::assertSame([$oauth], DiscoveryMode::OAuth->urls($issuer));
        self::assertSame([$openId], DiscoveryMode::OpenIdConnect->urls($issuer));
        self::assertSame([$oauth, $openId], DiscoveryMode::Auto->urls($issuer));
    }

    #[Test]
    public function itDiscoversAndCachesMetadata(): void
    {
        $this->test->http->queueResponse(200, self::document());
        $resolver = new DiscoveryMetadataResolver(self::ISSUER, $this->test->environment, DiscoveryMode::OAuth, 600);

        $metadata = $resolver->resolve();

        self::assertSame(self::ISSUER, $resolver->issuer());
        self::assertSame('https://op.example/token', $metadata->tokenEndpoint());
        self::assertSame('https://op.example/.well-known/oauth-authorization-server/realms/main', (string) $this->test->http->lastRequest()->getUri());
        self::assertSame($metadata, $resolver->resolve(), 'resolved metadata is memoized');
        self::assertSame([600], array_values($this->test->cache->ttls));

        $secondInstance = new DiscoveryMetadataResolver(self::ISSUER, $this->test->environment, DiscoveryMode::OAuth);
        self::assertSame('https://op.example/token', $secondInstance->resolve()->tokenEndpoint());
        self::assertCount(1, $this->test->http->requests, 'the second instance uses the cache');
    }

    #[Test]
    public function autoModeFallsBackToOpenIdConnectDiscoveryOn404(): void
    {
        $this->test->http->queueResponse(404, '')->queueResponse(200, self::document());

        (new DiscoveryMetadataResolver(self::ISSUER, $this->test->environment))->resolve();

        self::assertSame('https://op.example/realms/main/.well-known/openid-configuration', (string) $this->test->http->lastRequest()->getUri());
    }

    #[Test]
    public function autoModeDoesNotFallBackOnOtherErrors(): void
    {
        $this->test->http->queueResponse(500, '');

        $this->expectException(TransportException::class);

        (new DiscoveryMetadataResolver(self::ISSUER, $this->test->environment))->resolve();
    }

    #[Test]
    public function theLastFailureIsReported(): void
    {
        $this->test->http->queueResponse(404, '')->queueResponse(404, '');

        $this->expectException(TransportException::class);

        (new DiscoveryMetadataResolver(self::ISSUER, $this->test->environment))->resolve();
    }

    #[Test]
    public function metadataOfAnotherIssuerIsRejectedAndNotCached(): void
    {
        $this->test->http->queueResponse(200, ['issuer' => 'https://evil.example'] + self::document());

        try {
            (new DiscoveryMetadataResolver(self::ISSUER, $this->test->environment, DiscoveryMode::OpenIdConnect))->resolve();
            self::fail('Expected an exception.');
        } catch (MetadataException) {
            self::assertSame([], $this->test->cache->values);
        }
    }

    #[Test]
    public function corruptCacheEntriesTriggerANewDiscovery(): void
    {
        $resolver = new DiscoveryMetadataResolver(self::ISSUER, $this->test->environment, DiscoveryMode::OAuth);
        $this->test->http->queueResponse(200, self::document());
        $resolver->resolve();
        $key = (string) array_key_first($this->test->cache->values);
        $this->test->cache->values[$key] = ['issuer' => 'https://evil.example'];

        $this->test->http->queueResponse(200, self::document());
        (new DiscoveryMetadataResolver(self::ISSUER, $this->test->environment, DiscoveryMode::OAuth))->resolve();

        self::assertCount(2, $this->test->http->requests);
    }

    #[Test]
    public function refreshBypassesMemoizationAndCache(): void
    {
        $resolver = new DiscoveryMetadataResolver(self::ISSUER, $this->test->environment, DiscoveryMode::OAuth);
        $this->test->http->queueResponse(200, self::document());
        $resolver->resolve();

        $this->test->http->queueResponse(200, ['token_endpoint' => 'https://op.example/token2'] + self::document());

        self::assertSame('https://op.example/token2', $resolver->refresh()->tokenEndpoint());
        self::assertSame('https://op.example/token2', $resolver->resolve()->tokenEndpoint());
    }

    #[Test]
    public function staticMetadataIsReturnedAsIs(): void
    {
        $metadata = AuthorizationServerMetadata::fromArray(self::document());
        $resolver = new StaticMetadataResolver($metadata);

        self::assertSame(self::ISSUER, $resolver->issuer());
        self::assertSame($metadata, $resolver->resolve());
        self::assertSame($metadata, $resolver->refresh());
    }

    /**
     * @return array<string, mixed>
     */
    private static function document(): array
    {
        return [
            'issuer' => self::ISSUER,
            'authorization_endpoint' => 'https://op.example/auth',
            'token_endpoint' => 'https://op.example/token',
        ];
    }
}
