<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Metadata;

use Sritterkh\OAuth\Exception\MetadataException;
use Sritterkh\OAuth\Http\UrlPolicy;

/**
 * Authorization server metadata (RFC 8414, section 2) including the members registered by later specifications
 * (RFC 7009, RFC 7662, RFC 8628, RFC 8705, RFC 9126, RFC 9207, RFC 9449).
 *
 * The values are validated for their types; members with wrong types make the whole document invalid, because
 * silently ignoring them could hide downgrade attempts. Members not modelled here remain accessible via {@see get()}.
 */
final class AuthorizationServerMetadata
{
    private const ENDPOINTS = [
        'authorization_endpoint', 'token_endpoint', 'jwks_uri', 'registration_endpoint', 'revocation_endpoint',
        'introspection_endpoint', 'device_authorization_endpoint', 'pushed_authorization_request_endpoint',
        'userinfo_endpoint', 'end_session_endpoint',
    ];

    private const STRING_LISTS = [
        'scopes_supported', 'response_types_supported', 'response_modes_supported', 'grant_types_supported',
        'token_endpoint_auth_methods_supported', 'token_endpoint_auth_signing_alg_values_supported',
        'revocation_endpoint_auth_methods_supported', 'introspection_endpoint_auth_methods_supported',
        'code_challenge_methods_supported', 'dpop_signing_alg_values_supported',
        'authorization_details_types_supported', 'prompt_values_supported', 'acr_values_supported',
        'request_object_signing_alg_values_supported',
    ];

    private const BOOLEANS = [
        'authorization_response_iss_parameter_supported', 'require_pushed_authorization_requests',
        'tls_client_certificate_bound_access_tokens', 'require_signed_request_object',
        'request_parameter_supported', 'request_uri_parameter_supported',
    ];

    /**
     * @param array<string, mixed> $data
     */
    private function __construct(
        public readonly string $issuer,
        private readonly array $data,
    ) {}

    /**
     * @param array<string, mixed> $data
     * @param string|null          $expectedIssuer if given, "issuer" must be identical (RFC 8414, section 3.3)
     *
     * @throws MetadataException
     */
    public static function fromArray(array $data, ?string $expectedIssuer = null): self
    {
        $issuer = $data['issuer'] ?? null;
        if (!\is_string($issuer) || !UrlPolicy::isAbsoluteHttpUrl($issuer) || str_contains($issuer, '?')) {
            throw MetadataException::invalid('The metadata has no valid "issuer" (an absolute URL without query and fragment is required).');
        }

        if ($expectedIssuer !== null && $issuer !== $expectedIssuer) {
            throw MetadataException::invalid(
                \sprintf('The issuer "%s" in the metadata does not match the expected issuer "%s".', $issuer, $expectedIssuer),
                ['expected_issuer' => $expectedIssuer, 'actual_issuer' => $issuer],
            );
        }

        foreach (self::ENDPOINTS as $member) {
            if (\array_key_exists($member, $data) && (!\is_string($data[$member]) || !UrlPolicy::isAbsoluteHttpUrl($data[$member]))) {
                throw MetadataException::invalid(\sprintf('The metadata member "%s" must be an absolute URL.', $member), ['issuer' => $issuer]);
            }
        }

        foreach (self::STRING_LISTS as $member) {
            if (\array_key_exists($member, $data) && !self::isStringList($data[$member])) {
                throw MetadataException::invalid(\sprintf('The metadata member "%s" must be an array of strings.', $member), ['issuer' => $issuer]);
            }
        }

        foreach (self::BOOLEANS as $member) {
            if (\array_key_exists($member, $data) && !\is_bool($data[$member])) {
                throw MetadataException::invalid(\sprintf('The metadata member "%s" must be a boolean.', $member), ['issuer' => $issuer]);
            }
        }

        if (\array_key_exists('mtls_endpoint_aliases', $data)) {
            $aliases = $data['mtls_endpoint_aliases'];
            if (!\is_array($aliases) || array_filter($aliases, static fn(mixed $url): bool => !\is_string($url) || !UrlPolicy::isAbsoluteHttpUrl($url)) !== []) {
                throw MetadataException::invalid('The metadata member "mtls_endpoint_aliases" must map endpoint names to absolute URLs.', ['issuer' => $issuer]);
            }
        }

        return new self($issuer, $data);
    }

    public function authorizationEndpoint(): ?string
    {
        return $this->string('authorization_endpoint');
    }

    public function tokenEndpoint(): ?string
    {
        return $this->string('token_endpoint');
    }

    public function jwksUri(): ?string
    {
        return $this->string('jwks_uri');
    }

    public function registrationEndpoint(): ?string
    {
        return $this->string('registration_endpoint');
    }

    public function revocationEndpoint(): ?string
    {
        return $this->string('revocation_endpoint');
    }

    public function introspectionEndpoint(): ?string
    {
        return $this->string('introspection_endpoint');
    }

    public function deviceAuthorizationEndpoint(): ?string
    {
        return $this->string('device_authorization_endpoint');
    }

    public function pushedAuthorizationRequestEndpoint(): ?string
    {
        return $this->string('pushed_authorization_request_endpoint');
    }

    /**
     * @return list<string>|null null if the server does not advertise the member
     */
    public function scopesSupported(): ?array
    {
        return $this->stringList('scopes_supported');
    }

    /**
     * @return list<string>|null
     */
    public function responseTypesSupported(): ?array
    {
        return $this->stringList('response_types_supported');
    }

    /**
     * @return list<string>|null
     */
    public function grantTypesSupported(): ?array
    {
        return $this->stringList('grant_types_supported');
    }

    /**
     * Token endpoint authentication methods; defaults to ["client_secret_basic"] if omitted (RFC 8414, section 2).
     *
     * @return list<string>
     */
    public function tokenEndpointAuthMethodsSupported(): array
    {
        return $this->stringList('token_endpoint_auth_methods_supported') ?? ['client_secret_basic'];
    }

    /**
     * @return list<string>|null
     */
    public function tokenEndpointAuthSigningAlgValuesSupported(): ?array
    {
        return $this->stringList('token_endpoint_auth_signing_alg_values_supported');
    }

    /**
     * @return list<string>|null null if the server does not advertise PKCE support (it may still support it)
     */
    public function codeChallengeMethodsSupported(): ?array
    {
        return $this->stringList('code_challenge_methods_supported');
    }

    /**
     * RFC 9207: whether the server includes "iss" in authorization responses.
     */
    public function authorizationResponseIssParameterSupported(): bool
    {
        return ($this->data['authorization_response_iss_parameter_supported'] ?? false) === true;
    }

    public function requirePushedAuthorizationRequests(): bool
    {
        return ($this->data['require_pushed_authorization_requests'] ?? false) === true;
    }

    /**
     * @return list<string>|null
     */
    public function requestObjectSigningAlgValuesSupported(): ?array
    {
        return $this->stringList('request_object_signing_alg_values_supported');
    }

    /**
     * RFC 9101, section 10.5: the server rejects authorization requests without a signed request object.
     */
    public function requireSignedRequestObject(): bool
    {
        return ($this->data['require_signed_request_object'] ?? false) === true;
    }

    /**
     * Whether the "request" parameter is supported; null if not advertised (OpenID Connect Discovery 1.0, section 3).
     */
    public function requestParameterSupported(): ?bool
    {
        $value = $this->data['request_parameter_supported'] ?? null;

        return \is_bool($value) ? $value : null;
    }

    /**
     * Whether the "request_uri" parameter is supported; null if not advertised.
     */
    public function requestUriParameterSupported(): ?bool
    {
        $value = $this->data['request_uri_parameter_supported'] ?? null;

        return \is_bool($value) ? $value : null;
    }

    /**
     * @return list<string>|null
     */
    public function dpopSigningAlgValuesSupported(): ?array
    {
        return $this->stringList('dpop_signing_alg_values_supported');
    }

    /**
     * RFC 8705, section 5: alternative endpoints for mutual TLS.
     *
     * @return array<string, string>
     */
    public function mtlsEndpointAliases(): array
    {
        /** @var array<string, string> validated in fromArray() */
        return $this->data['mtls_endpoint_aliases'] ?? [];
    }

    /**
     * The metadata with the mutual-TLS endpoint aliases in place of the regular endpoints (RFC 8705, section 5).
     */
    public function withMtlsEndpointAliases(): self
    {
        $aliases = array_intersect_key($this->mtlsEndpointAliases(), array_flip(self::ENDPOINTS));

        return $aliases === [] ? $this : new self($this->issuer, $aliases + $this->data);
    }

    /**
     * Raw access to any member, e.g. for extensions.
     */
    public function get(string $member): mixed
    {
        return $this->data[$member] ?? null;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return $this->data;
    }

    private function string(string $member): ?string
    {
        /** @var string|null validated in fromArray() */
        return $this->data[$member] ?? null;
    }

    /**
     * @return list<string>|null
     */
    private function stringList(string $member): ?array
    {
        /** @var list<string>|null validated in fromArray() */
        return $this->data[$member] ?? null;
    }

    private static function isStringList(mixed $value): bool
    {
        return \is_array($value) && array_is_list($value) && array_filter($value, \is_string(...)) === $value;
    }
}
