<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\ClientAuth;

use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Profile\EffectivePolicy;

/**
 * Public client without credentials (RFC 6749, section 2.1): only the client ID is sent. Public clients rely on
 * PKCE for the security of the authorization code.
 */
final class NoClientAuthentication implements ClientAuthentication
{
    public function methods(): array
    {
        return [ClientAuthenticationMethod::None];
    }

    public function validate(EffectivePolicy $policy): array
    {
        return [];
    }

    public function authenticate(FormRequest $request, ClientAuthenticationContext $context): FormRequest
    {
        return $request->withParameter('client_id', $context->clientId);
    }
}
