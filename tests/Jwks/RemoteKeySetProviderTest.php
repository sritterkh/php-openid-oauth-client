<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Jwks;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\KeyNotFoundException;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\WebToken\WebTokenJwsSigner;
use Sritterkh\Jose\WebToken\WebTokenJwsVerifier;
use Sritterkh\Jose\WebToken\WebTokenKeyGenerator;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Jwks\KeySetVerifier;
use Sritterkh\OAuth\Jwks\RemoteKeySetProvider;
use Sritterkh\OAuth\Jwks\StaticKeySetProvider;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

#[CoversClass(RemoteKeySetProvider::class)]
#[CoversClass(StaticKeySetProvider::class)]
#[CoversClass(KeySetVerifier::class)]
final class RemoteKeySetProviderTest extends TestCase
{
    private const URI = 'https://op.example/jwks';

    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
    }

    #[Test]
    public function keysAreFetchedOnceAndCached(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'k1');
        $this->test->http->queueResponse(200, new JwkSet($key)->toPublic()->toArray());

        $provider = new RemoteKeySetProvider(self::URI, $this->test->environment, 600);

        self::assertSame('k1', $provider->keys()->keys()[0]?->keyId());
        self::assertSame($provider->keys(), $provider->keys());
        self::assertSame('k1', new RemoteKeySetProvider(self::URI, $this->test->environment)->keys()->keys()[0]?->keyId());
        self::assertCount(1, $this->test->http->requests);
        self::assertSame([600], array_values($this->test->cache->ttls));
    }

    #[Test]
    public function refreshesAreRateLimited(): void
    {
        $this->test->http->queueResponse(200, ['keys' => []])->queueResponse(200, ['keys' => []])->queueResponse(200, ['keys' => []]);
        $provider = new RemoteKeySetProvider(self::URI, $this->test->environment, minimumRefreshInterval: 60);
        $provider->keys();

        $provider->refresh();
        self::assertCount(2, $this->test->http->requests, 'the first refresh after a load fetches: the keys may just have been rotated');

        $provider->refresh();
        $provider->refresh();
        self::assertCount(2, $this->test->http->requests, 'further refreshes within the interval are suppressed');

        $this->test->clock->advance('+61 seconds');
        $provider->refresh();
        self::assertCount(3, $this->test->http->requests);
    }

    #[Test]
    public function aRotationRightAfterTheLoadIsFollowedWithTheDefaultInterval(): void
    {
        $old = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'old');
        $new = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'new');
        $this->test->http->queueResponse(200, new JwkSet($old)->toPublic()->toArray())->queueResponse(200, new JwkSet($new)->toPublic()->toArray());
        $verifier = new KeySetVerifier(new WebTokenJwsVerifier(), new RemoteKeySetProvider(self::URI, $this->test->environment));
        $verifier->verify(new WebTokenJwsSigner()->sign('{}', $old, SignatureAlgorithm::ES256), [SignatureAlgorithm::ES256]);

        $verified = new KeySetVerifier(new WebTokenJwsVerifier(), new RemoteKeySetProvider(self::URI, $this->test->environment))
            ->verify(new WebTokenJwsSigner()->sign('{}', $new, SignatureAlgorithm::ES256), [SignatureAlgorithm::ES256]);

        self::assertSame('new', $verified->key->keyId());
    }

    #[Test]
    public function aRefreshWithoutCacheEntryFetches(): void
    {
        $this->test->http->queueResponse(200, ['keys' => []]);

        self::assertCount(0, new RemoteKeySetProvider(self::URI, $this->test->environment)->refresh());
    }

    #[Test]
    public function corruptCacheEntriesAreIgnored(): void
    {
        $this->test->http->queueResponse(200, ['keys' => []])->queueResponse(200, ['keys' => []]);
        new RemoteKeySetProvider(self::URI, $this->test->environment)->keys();
        $key = (string) array_key_first($this->test->cache->values);
        $this->test->cache->values[$key] = ['set' => ['keys' => 'invalid']];

        new RemoteKeySetProvider(self::URI, $this->test->environment)->keys();

        self::assertCount(2, $this->test->http->requests);
    }

    #[Test]
    public function invalidKeySetsAreInvalidResponses(): void
    {
        $this->test->http->queueResponse(200, ['keys' => 'none']);

        $this->expectException(InvalidResponseException::class);

        new RemoteKeySetProvider(self::URI, $this->test->environment)->keys();
    }

    #[Test]
    public function theVerifierRefreshesOnceAfterAKeyRotation(): void
    {
        $old = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'old');
        $new = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'new');
        $this->test->http->queueResponse(200, new JwkSet($old)->toPublic()->toArray())->queueResponse(200, new JwkSet($old, $new)->toPublic()->toArray());
        $provider = new RemoteKeySetProvider(self::URI, $this->test->environment, minimumRefreshInterval: 0);
        $provider->keys();
        $token = new WebTokenJwsSigner()->sign('{}', $new, SignatureAlgorithm::ES256);

        $verified = new KeySetVerifier(new WebTokenJwsVerifier(), $provider)->verify($token, [SignatureAlgorithm::ES256]);

        self::assertSame('new', $verified->key->keyId());
        self::assertCount(2, $this->test->http->requests);
    }

    #[Test]
    public function unknownKeysFailAfterTheRefresh(): void
    {
        $key = new WebTokenKeyGenerator()->generateSigningKey(SignatureAlgorithm::ES256, 'unknown');
        $verifier = new KeySetVerifier(new WebTokenJwsVerifier(), new StaticKeySetProvider(new JwkSet()));

        $this->expectException(KeyNotFoundException::class);

        $verifier->verify(new WebTokenJwsSigner()->sign('{}', $key, SignatureAlgorithm::ES256), [SignatureAlgorithm::ES256]);
    }
}
