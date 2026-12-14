<?php

declare(strict_types=1);

namespace Authwerk\OAuth\ClientAuth;

use Authwerk\OAuth\Http\FormRequest;
use Authwerk\OAuth\Profile\EffectivePolicy;

/**
 * Public client without credentials (RFC 6749, section 2.1): only the client ID is sent. Public clients rely on
 * PKCE for the security of the authorization code.
 */
final class NoClientAuthentication implements ClientAuthentication
{
    public function method(): ClientAuthenticationMethod
    {
        return ClientAuthenticationMethod::None;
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
