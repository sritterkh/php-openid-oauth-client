<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Http;

use Psr\Clock\ClockInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Psr\SimpleCache\CacheInterface;
use Sritterkh\Jose\JoseProvider;
use Sritterkh\OAuth\Credential\DefaultKeyProvider;
use Sritterkh\OAuth\Credential\KeyProvider;

/**
 * The services a client uses: HTTP, caching, time, cryptography, key resolution and logging.
 *
 * In contrast to the configuration, the environment is provided by the framework's DI container and is usually
 * shared by all clients of an application. Caches are namespaced per client, so sharing a cache is safe.
 */
final class Environment
{
    public function __construct(
        public readonly ClientInterface $httpClient,
        public readonly RequestFactoryInterface $requestFactory,
        public readonly StreamFactoryInterface $streamFactory,
        public readonly CacheInterface $cache,
        public readonly JoseProvider $jose,
        public readonly ClockInterface $clock = new SystemClock(),
        public readonly KeyProvider $keys = new DefaultKeyProvider(),
        public readonly LoggerInterface $logger = new NullLogger(),
    ) {}

    /**
     * The same services with another HTTP client, e.g. one presenting a TLS client certificate.
     */
    public function withHttpClient(ClientInterface $httpClient): self
    {
        return new self($httpClient, $this->requestFactory, $this->streamFactory, $this->cache, $this->jose, $this->clock, $this->keys, $this->logger);
    }
}
