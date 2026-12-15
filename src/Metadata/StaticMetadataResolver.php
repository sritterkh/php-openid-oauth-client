<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Metadata;

/**
 * Uses metadata provided in the configuration, for servers without discovery.
 */
final class StaticMetadataResolver implements MetadataResolver
{
    public function __construct(private readonly AuthorizationServerMetadata $metadata) {}

    public function issuer(): string
    {
        return $this->metadata->issuer;
    }

    public function resolve(): AuthorizationServerMetadata
    {
        return $this->metadata;
    }

    public function refresh(): AuthorizationServerMetadata
    {
        return $this->metadata;
    }
}
