<?php

declare(strict_types=1);

namespace Authwerk\OAuth\ClientAuth;

use Authwerk\OAuth\Http\Environment;
use Authwerk\OAuth\Metadata\AuthorizationServerMetadata;
use Authwerk\OAuth\Profile\EffectivePolicy;

final class ClientAuthenticationContext
{
    public function __construct(
        public readonly string $clientId,
        public readonly AuthorizationServerMetadata $metadata,
        public readonly EffectivePolicy $policy,
        public readonly Environment $environment,
    ) {}
}
