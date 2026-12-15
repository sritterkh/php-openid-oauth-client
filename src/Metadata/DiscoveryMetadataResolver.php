<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Metadata;

use Sritterkh\OAuth\Exception\MetadataException;
use Sritterkh\OAuth\Exception\ProtocolErrorException;
use Sritterkh\OAuth\Exception\TransportException;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Http\Transport;

/**
 * Discovers metadata from the well-known locations of the issuer and caches it (PSR-16).
 *
 * The "issuer" of the document must be identical to the configured issuer (RFC 8414, section 3.3; OpenID Connect
 * Discovery 1.0, section 4.3), which prevents one server from impersonating another.
 */
final class DiscoveryMetadataResolver implements MetadataResolver
{
    private ?AuthorizationServerMetadata $metadata = null;

    /**
     * @param int $cacheTtl seconds to cache the metadata
     */
    public function __construct(
        private readonly string $issuer,
        private readonly Environment $environment,
        private readonly DiscoveryMode $mode = DiscoveryMode::Auto,
        private readonly int $cacheTtl = 3600,
    ) {}

    public function issuer(): string
    {
        return $this->issuer;
    }

    public function resolve(): AuthorizationServerMetadata
    {
        if ($this->metadata !== null) {
            return $this->metadata;
        }

        $cached = $this->environment->cache->get($this->cacheKey());
        if (\is_array($cached)) {
            try {
                /** @var array<string, mixed> $cached */
                return $this->metadata = AuthorizationServerMetadata::fromArray($cached, $this->issuer);
            } catch (MetadataException) {
                // Corrupt or outdated cache entry: discover again.
            }
        }

        return $this->discover();
    }

    public function refresh(): AuthorizationServerMetadata
    {
        $this->metadata = null;
        $this->environment->cache->delete($this->cacheKey());

        return $this->discover();
    }

    private function discover(): AuthorizationServerMetadata
    {
        $transport = new Transport($this->environment);
        $urls = $this->mode->urls($this->issuer);

        foreach ($urls as $index => $url) {
            try {
                $response = $transport->getJson($url, 'metadata endpoint');
            } catch (TransportException|ProtocolErrorException $e) {
                $isLast = $index === \count($urls) - 1;
                if ($isLast || ($e->context()['http_status'] ?? null) !== 404) {
                    throw $e;
                }

                continue;
            }

            $metadata = AuthorizationServerMetadata::fromArray($response->data, $this->issuer);
            $this->environment->cache->set($this->cacheKey(), $response->data, $this->cacheTtl);
            $this->environment->logger->debug('Discovered metadata of {issuer} from {url}.', ['issuer' => $this->issuer, 'url' => $url]);

            return $this->metadata = $metadata;
        }

        throw MetadataException::invalid('No metadata URL could be determined.'); // @codeCoverageIgnore
    }

    private function cacheKey(): string
    {
        return 'oauth.metadata.' . hash('sha256', $this->mode->value . "\n" . $this->issuer);
    }
}
