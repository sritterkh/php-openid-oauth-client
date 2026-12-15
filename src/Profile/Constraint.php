<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;

/**
 * A custom profile rule that cannot be expressed declaratively.
 */
interface Constraint
{
    /**
     * Checks the client configuration when it is built.
     *
     * @return list<string> violation messages; empty if the configuration complies
     */
    public function checkConfiguration(ClientConfiguration $configuration): array;

    /**
     * Checks the authorization server metadata once it is known.
     *
     * @return list<string> violation messages; empty if the server complies
     */
    public function checkMetadata(AuthorizationServerMetadata $metadata, ClientConfiguration $configuration): array;
}
