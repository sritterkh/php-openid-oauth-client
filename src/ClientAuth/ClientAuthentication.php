<?php

declare(strict_types=1);

namespace Authwerk\OAuth\ClientAuth;

use Authwerk\OAuth\Exception\ConfigurationException;
use Authwerk\OAuth\Http\FormRequest;
use Authwerk\OAuth\Profile\EffectivePolicy;

/**
 * Authenticates the client at the token, revocation, introspection and PAR endpoints.
 */
interface ClientAuthentication
{
    public function method(): ClientAuthenticationMethod;

    /**
     * @return list<string> violation messages, e.g. a configured algorithm the profiles do not allow
     */
    public function validate(EffectivePolicy $policy): array;

    /**
     * @throws ConfigurationException if the credentials cannot be used
     */
    public function authenticate(FormRequest $request, ClientAuthenticationContext $context): FormRequest;
}
