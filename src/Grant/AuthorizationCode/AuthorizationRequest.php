<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\AuthorizationCode;

use InvalidArgumentException;
use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;

/**
 * What the application wants to request. Immutable; all values are optional.
 */
final class AuthorizationRequest
{
    /** Parameters controlled by the client that must not be set directly. */
    public const RESERVED_PARAMETERS = [
        'response_type', 'client_id', 'redirect_uri', 'state', 'code_challenge', 'code_challenge_method', 'request',
        'request_uri', 'client_secret', 'client_assertion', 'client_assertion_type',
    ];

    /**
     * @param list<string>|null     $scopes     null: use the scopes of the configuration
     * @param array<string, string> $parameters additional parameters (e.g. "login_hint", "ui_locales")
     */
    public function __construct(
        public readonly ?array $scopes = null,
        public readonly ?string $redirectUri = null,
        public readonly array $parameters = [],
    ) {
        foreach (array_keys($parameters) as $name) {
            self::assertNotReserved($name);
        }
    }

    public function withScopes(string ...$scopes): self
    {
        return new self(array_values(array_unique($scopes)), $this->redirectUri, $this->parameters);
    }

    public function withRedirectUri(string $redirectUri): self
    {
        return new self($this->scopes, $redirectUri, $this->parameters);
    }

    /**
     * Requests fine-grained permissions (RFC 9396). With pushed authorization requests, they never pass the browser.
     */
    public function withAuthorizationDetails(AuthorizationDetails $details): self
    {
        return new self($this->scopes, $this->redirectUri, [...$this->parameters, 'authorization_details' => $details->toJson()]);
    }

    public function withParameter(string $name, string $value): self
    {
        return new self($this->scopes, $this->redirectUri, [...$this->parameters, $name => $value]);
    }

    private static function assertNotReserved(string $name): void
    {
        if (\in_array($name, self::RESERVED_PARAMETERS, true) || $name === 'scope') {
            throw new InvalidArgumentException(\sprintf('The parameter "%s" is managed by the client and cannot be set directly.', $name));
        }
    }
}
