<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\ClientAuth;

use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Profile\EffectivePolicy;

/**
 * Authenticates the client at the token, revocation, introspection and PAR endpoints.
 */
interface ClientAuthentication
{
    /**
     * The methods this authentication can perform, e.g. one for a fixed method or several for automatic selection.
     * The negotiator picks the strongest one the profiles and the server allow.
     *
     * @return non-empty-list<ClientAuthenticationMethod>
     */
    public function methods(): array;

    /**
     * @return list<string> violation messages, e.g. a configured algorithm the profiles do not allow
     */
    public function validate(EffectivePolicy $policy): array;

    /**
     * Authenticates the request with the method in {@see ClientAuthenticationContext::$method}.
     *
     * @throws ConfigurationException if the credentials cannot be used
     */
    public function authenticate(FormRequest $request, ClientAuthenticationContext $context): FormRequest;
}
