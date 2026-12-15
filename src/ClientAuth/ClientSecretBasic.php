<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\ClientAuth;

use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Profile\EffectivePolicy;

/**
 * HTTP Basic authentication with client ID and secret (RFC 6749, section 2.3.1). Both values are form-urlencoded
 * before Base64 encoding, as the specification requires.
 */
final class ClientSecretBasic implements ClientAuthentication
{
    public function __construct(private readonly SecretReference $secret) {}

    public function methods(): array
    {
        return [ClientAuthenticationMethod::ClientSecretBasic];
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
        $secret = $context->environment->keys->secret($this->secret);

        return $request->withHeader('Authorization', 'Basic ' . base64_encode(urlencode($context->clientId) . ':' . urlencode($secret)));
    }
}
