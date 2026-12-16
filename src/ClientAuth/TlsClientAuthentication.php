<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\ClientAuth;

use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Profile\EffectivePolicy;

/**
 * Client authentication with the TLS client certificate (RFC 8705, section 2): "tls_client_auth" for certificates
 * of a PKI (registered by subject DN or SAN), "self_signed_tls_client_auth" for self-signed certificates (registered
 * as JWK with "x5c"). Requires the "mtls" extension; the request itself only names the client.
 */
final class TlsClientAuthentication implements ClientAuthentication
{
    public function __construct(private readonly bool $selfSigned = false) {}

    public static function selfSigned(): self
    {
        return new self(true);
    }

    public function methods(): array
    {
        return [$this->selfSigned ? ClientAuthenticationMethod::SelfSignedTlsClientAuth : ClientAuthenticationMethod::TlsClientAuth];
    }

    public function validate(EffectivePolicy $policy): array
    {
        $method = $this->methods()[0];

        return $policy->allowsClientAuthenticationMethod($method) ? [] : [\sprintf('The client authentication method "%s" is not allowed by the active profiles.', $method->value)];
    }

    public function authenticate(FormRequest $request, ClientAuthenticationContext $context): FormRequest
    {
        return $request->withParameter('client_id', $context->clientId);
    }
}
