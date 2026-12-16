<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Jar;

use DateTimeImmutable;
use Psr\Clock\ClockInterface;
use Psr\SimpleCache\CacheInterface;
use Sritterkh\Jose\Serialization\Base64Url;

/**
 * Keeps request objects in a PSR-16 cache under random identifiers. The application serves them at
 * "<base URL><identifier>" with the content type "application/oauth-authz-req+jwt":
 *
 * ```php
 * $publisher = new CacheRequestObjectPublisher($cache, 'https://www.example.com/request-objects/', $clock);
 *
 * // GET /request-objects/{id}
 * $requestObject = $publisher->find($id) ?? throw new NotFound();
 * return $response->withHeader('Content-Type', CacheRequestObjectPublisher::CONTENT_TYPE)->withBody(...);
 * ```
 */
final class CacheRequestObjectPublisher implements RequestObjectPublisher
{
    public const CONTENT_TYPE = 'application/oauth-authz-req+jwt';
    private const PREFIX = 'oauth.jar.';

    /**
     * @param string $baseUrl absolute https URL the identifier is appended to, e.g. "https://www.example.com/request-objects/"
     */
    public function __construct(
        private readonly CacheInterface $cache,
        private readonly string $baseUrl,
        private readonly ClockInterface $clock,
    ) {}

    public function publish(string $requestObject, DateTimeImmutable $expiresAt): string
    {
        $id = Base64Url::encode(random_bytes(32));
        $this->cache->set(self::PREFIX . $id, $requestObject, max(1, $expiresAt->getTimestamp() - $this->clock->now()->getTimestamp()));

        return $this->baseUrl . $id;
    }

    /**
     * The request object published under the identifier, or null if unknown or expired.
     */
    public function find(string $id): ?string
    {
        if (preg_match('/^[A-Za-z0-9_-]{43}$/D', $id) !== 1) {
            return null;
        }
        $requestObject = $this->cache->get(self::PREFIX . $id);

        return \is_string($requestObject) ? $requestObject : null;
    }
}
