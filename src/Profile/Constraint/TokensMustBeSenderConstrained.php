<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile\Constraint;

use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Dpop\Dpop;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Profile\Constraint;

/**
 * Bearer tokens must not be accepted: DPoP must be required, mutual TLS needs a server issuing certificate-bound
 * tokens (FAPI 2.0 Security Profile, section 5.3.3.5).
 */
final class TokensMustBeSenderConstrained implements Constraint
{
    public function checkConfiguration(ClientConfiguration $configuration): array
    {
        foreach ($configuration->extensions as $extension) {
            if ($extension instanceof Dpop && !$extension->required) {
                return ['DPoP must not be optional: bearer tokens are not acceptable.'];
            }
        }

        return [];
    }

    public function checkMetadata(AuthorizationServerMetadata $metadata, ClientConfiguration $configuration): array
    {
        if ($configuration->hasExtension('dpop') || $metadata->get('tls_client_certificate_bound_access_tokens') === true) {
            return [];
        }

        return ['The server does not issue certificate-bound access tokens ("tls_client_certificate_bound_access_tokens"); use DPoP.'];
    }
}
