<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile\Constraint;

use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Profile\Constraint;

/**
 * The server must list S256 in "code_challenge_methods_supported". RFC 8414 defines an absent member as "PKCE is not
 * supported"; the baseline profile tolerates the omission, stricter profiles do not.
 */
final class ServerMustAdvertisePkce implements Constraint
{
    public function checkConfiguration(ClientConfiguration $configuration): array
    {
        return [];
    }

    public function checkMetadata(AuthorizationServerMetadata $metadata, ClientConfiguration $configuration): array
    {
        return \in_array('S256', $metadata->codeChallengeMethodsSupported() ?? [], true)
            ? []
            : ['The authorization server must advertise PKCE with S256 in "code_challenge_methods_supported".'];
    }
}
