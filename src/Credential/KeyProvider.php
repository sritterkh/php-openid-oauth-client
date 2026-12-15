<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Credential;

use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\OAuth\Exception\ConfigurationException;

/**
 * Resolves key and secret references. Implement this to connect a framework's secret storage.
 */
interface KeyProvider
{
    /**
     * @throws ConfigurationException if the reference cannot be resolved
     */
    public function keys(KeyReference $reference): JwkSet;

    /**
     * @throws ConfigurationException if the reference cannot be resolved
     */
    public function secret(SecretReference $reference): string;
}
