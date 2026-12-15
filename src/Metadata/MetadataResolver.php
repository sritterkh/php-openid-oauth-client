<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Metadata;

use Sritterkh\OAuth\Exception\MetadataException;
use Sritterkh\OAuth\Exception\TransportException;

/**
 * Provides the metadata of the authorization server a client talks to.
 */
interface MetadataResolver
{
    /**
     * The issuer identifier the metadata must belong to.
     */
    public function issuer(): string;

    /**
     * @throws MetadataException
     * @throws TransportException
     */
    public function resolve(): AuthorizationServerMetadata;

    /**
     * Discards cached metadata and resolves it again, e.g. after a key rotation or configuration change at the server.
     *
     * @throws MetadataException
     * @throws TransportException
     */
    public function refresh(): AuthorizationServerMetadata;
}
