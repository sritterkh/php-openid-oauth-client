<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Tests\Fixtures;

use Authwerk\OAuth\Client\ClientConfiguration;
use Authwerk\OAuth\Client\ClientContext;
use Authwerk\OAuth\Extension\Extension;
use Authwerk\OAuth\Metadata\AuthorizationServerMetadata;

/**
 * A configurable extension for tests.
 */
final class TestExtension implements Extension
{
    /**
     * @param list<string> $configurationViolations
     * @param list<string> $metadataViolations
     * @param list<object> $contributors
     */
    public function __construct(
        private readonly string $key = 'test',
        private readonly array $configurationViolations = [],
        private readonly array $metadataViolations = [],
        private readonly array $contributors = [],
    ) {}

    public function key(): string
    {
        return $this->key;
    }

    public function checkConfiguration(ClientConfiguration $configuration): array
    {
        return $this->configurationViolations;
    }

    public function checkMetadata(AuthorizationServerMetadata $metadata, ClientConfiguration $configuration): array
    {
        return $this->metadataViolations;
    }

    public function contributors(ClientContext $context): iterable
    {
        return $this->contributors;
    }
}
