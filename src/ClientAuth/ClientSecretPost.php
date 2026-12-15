<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\ClientAuth;

use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Profile\EffectivePolicy;

/**
 * Client ID and secret in the request body (RFC 6749, section 2.3.1). Prefer client_secret_basic or, better,
 * private_key_jwt.
 */
final class ClientSecretPost implements ClientAuthentication
{
    public function __construct(private readonly SecretReference $secret) {}

    public function methods(): array
    {
        return [ClientAuthenticationMethod::ClientSecretPost];
    }

    public function secret(): SecretReference
    {
        return $this->secret;
    }

    public function validate(EffectivePolicy $policy): array
    {
        return [];
    }

    public function authenticate(FormRequest $request, ClientAuthenticationContext $context): FormRequest
    {
        return $request->withParameters([
            'client_id' => $context->clientId,
            'client_secret' => $context->environment->keys->secret($this->secret),
        ]);
    }
}
