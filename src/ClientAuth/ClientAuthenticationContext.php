<?php

declare(strict_types=1);

namespace Authwerk\OAuth\ClientAuth;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\OAuth\Http\Environment;
use Authwerk\OAuth\Metadata\AuthorizationServerMetadata;
use Authwerk\OAuth\Profile\EffectivePolicy;

/**
 * What a client authentication needs at request time, including the negotiated method and assertion algorithm.
 */
final class ClientAuthenticationContext
{
    public function __construct(
        public readonly string $clientId,
        public readonly AuthorizationServerMetadata $metadata,
        public readonly EffectivePolicy $policy,
        public readonly Environment $environment,
        public readonly ?ClientAuthenticationMethod $method = null,
        public readonly ?SignatureAlgorithm $assertionAlgorithm = null,
    ) {}
}
