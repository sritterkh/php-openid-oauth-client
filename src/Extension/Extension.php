<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Extension;

use Authwerk\OAuth\Client\ClientConfiguration;
use Authwerk\OAuth\Client\ClientContext;
use Authwerk\OAuth\Metadata\AuthorizationServerMetadata;

/**
 * An optional protocol extension (e.g. PAR, DPoP, RAR). Extensions hook into the protocol flows by returning
 * contributors that implement the interfaces in {@see \Authwerk\OAuth\Pipeline}.
 */
interface Extension
{
    /**
     * Unique key, e.g. "dpop". Used by security profiles and array configurations.
     */
    public function key(): string;

    /**
     * @return list<string> violation messages for an invalid configuration
     */
    public function checkConfiguration(ClientConfiguration $configuration): array;

    /**
     * @return list<string> violation messages if the server lacks something the extension needs
     */
    public function checkMetadata(AuthorizationServerMetadata $metadata, ClientConfiguration $configuration): array;

    /**
     * @return iterable<object> objects implementing one or more pipeline interfaces
     */
    public function contributors(ClientContext $context): iterable;
}
