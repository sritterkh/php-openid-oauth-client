<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Jwks;

use Sritterkh\Jose\Exception\InvalidKeyException;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Http\Transport;

/**
 * Fetches a JWK Set from a URL and caches it (PSR-16).
 *
 * Refreshes are rate-limited: tokens with made-up key IDs must not make the client hammer the server, so a refresh
 * within {@see $minimumRefreshInterval} seconds of the previous fetch returns the cached keys.
 */
final class RemoteKeySetProvider implements KeySetProvider
{
    private ?JwkSet $keys = null;

    public function __construct(
        private readonly string $uri,
        private readonly Environment $environment,
        private readonly int $cacheTtl = 3600,
        private readonly int $minimumRefreshInterval = 60,
    ) {}

    public function keys(): JwkSet
    {
        if ($this->keys !== null) {
            return $this->keys;
        }

        $cached = $this->environment->cache->get($this->cacheKey());
        if (\is_array($cached) && \is_array($cached['set'] ?? null)) {
            try {
                /** @var array<string, mixed> $set */
                $set = $cached['set'];

                return $this->keys = JwkSet::fromArray($set);
            } catch (InvalidKeyException) {
                // Corrupt cache entry: fetch again.
            }
        }

        return $this->fetch();
    }

    public function refresh(): JwkSet
    {
        $cached = $this->environment->cache->get($this->cacheKey());
        $fetchedAt = \is_array($cached) && \is_int($cached['fetched_at'] ?? null) ? $cached['fetched_at'] : null;
        if ($fetchedAt !== null && $this->environment->clock->now()->getTimestamp() - $fetchedAt < $this->minimumRefreshInterval) {
            return $this->keys();
        }

        return $this->fetch();
    }

    private function fetch(): JwkSet
    {
        $response = new Transport($this->environment)->getJson($this->uri, 'JWKS endpoint');

        try {
            $keys = JwkSet::fromArray($response->data);
        } catch (InvalidKeyException $e) {
            throw InvalidResponseException::create(\sprintf('The JWK Set at "%s" is invalid: %s', $this->uri, $e->getMessage()), ['jwks_uri' => $this->uri]);
        }

        $this->environment->cache->set($this->cacheKey(), [
            'set' => $response->data,
            'fetched_at' => $this->environment->clock->now()->getTimestamp(),
        ], $this->cacheTtl);

        return $this->keys = $keys;
    }

    private function cacheKey(): string
    {
        return 'oauth.jwks.' . hash('sha256', $this->uri);
    }
}
