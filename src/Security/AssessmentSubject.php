<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security;

use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Credential\KeyProvider;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;

/**
 * What a security check looks at. Metadata, negotiation result and key provider are optional: without them,
 * only the configuration is assessed (e.g. while an administrator is still editing it).
 */
final class AssessmentSubject
{
    public function __construct(
        public readonly ClientConfiguration $configuration,
        public readonly ?AuthorizationServerMetadata $metadata = null,
        public readonly ?NegotiatedSecurity $negotiated = null,
        public readonly ?KeyProvider $keys = null,
    ) {}
}
