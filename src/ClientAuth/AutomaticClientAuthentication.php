<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\ClientAuth;

use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Profile\EffectivePolicy;

/**
 * Chooses the strongest client authentication method the available credentials, the profiles and the server allow.
 *
 * With a private key: private_key_jwt. With a client secret: client_secret_jwt (if the secret has at least 256 bits),
 * client_secret_basic or client_secret_post — in this order of preference. Without credentials: public client.
 * Ideal for admin interfaces: the administrator enters credentials, the client picks the best method after discovery.
 */
final class AutomaticClientAuthentication implements ClientAuthentication
{
    public function __construct(
        private readonly ?SecretReference $secret = null,
        private readonly ?KeyReference $key = null,
    ) {}

    public function secret(): ?SecretReference
    {
        return $this->secret;
    }

    public function key(): ?KeyReference
    {
        return $this->key;
    }

    public function methods(): array
    {
        $methods = [];
        if ($this->key !== null) {
            $methods[] = ClientAuthenticationMethod::PrivateKeyJwt;
        }
        if ($this->secret !== null) {
            array_push($methods, ClientAuthenticationMethod::ClientSecretJwt, ClientAuthenticationMethod::ClientSecretBasic, ClientAuthenticationMethod::ClientSecretPost);
        }

        return $methods === [] ? [ClientAuthenticationMethod::None] : $methods;
    }

    public function validate(EffectivePolicy $policy): array
    {
        return [];
    }

    public function authenticate(FormRequest $request, ClientAuthenticationContext $context): FormRequest
    {
        $method = $context->method ?? $this->methods()[0];

        $delegate = match (true) {
            $method === ClientAuthenticationMethod::PrivateKeyJwt && $this->key !== null => new PrivateKeyJwt($this->key),
            $method === ClientAuthenticationMethod::ClientSecretJwt && $this->secret !== null => new ClientSecretJwt($this->secret),
            $method === ClientAuthenticationMethod::ClientSecretBasic && $this->secret !== null => new ClientSecretBasic($this->secret),
            $method === ClientAuthenticationMethod::ClientSecretPost && $this->secret !== null => new ClientSecretPost($this->secret),
            default => new NoClientAuthentication(),
        };

        return $delegate->authenticate($request, $context);
    }
}
