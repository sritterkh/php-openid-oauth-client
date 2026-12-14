<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Credential;

use Authwerk\Jose\Jwk\JwkSet;
use Authwerk\OAuth\Exception\ConfigurationException;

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
