<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Bearer;

use Psr\Http\Message\ResponseInterface;

/**
 * The error a resource server reports in a Bearer challenge (RFC 6750, section 3), e.g. "invalid_token" or
 * "insufficient_scope", and further parameters such as those of RFC 9470 ("acr_values", "max_age").
 */
final class BearerError
{
    /**
     * @param array<string, string> $parameters all challenge parameters
     */
    public function __construct(
        public readonly ?string $error,
        public readonly array $parameters,
    ) {}

    /**
     * The Bearer challenge of a response, or null if the response has none.
     */
    public static function fromResponse(ResponseInterface $response): ?self
    {
        foreach (WwwAuthenticate::fromResponse($response) as $challenge) {
            // RFC 9449, section 7.1: resource servers answer requests with DPoP-bound tokens with the "DPoP" scheme.
            if ($challenge->is('Bearer') || $challenge->is('DPoP')) {
                return new self($challenge->parameter('error'), $challenge->parameters);
            }
        }

        return null;
    }

    public function description(): ?string
    {
        return $this->parameters['error_description'] ?? null;
    }

    public function realm(): ?string
    {
        return $this->parameters['realm'] ?? null;
    }

    /**
     * Scopes the resource server requires ("scope" parameter).
     *
     * @return list<string>
     */
    public function scopes(): array
    {
        return array_values(array_filter(explode(' ', $this->parameters['scope'] ?? ''), static fn(string $scope): bool => $scope !== ''));
    }

    /**
     * The resource server requires a stronger or fresher user authentication (RFC 9470, section 3): obtain new tokens
     * with {@see acrValues()} and {@see maxAge()}, e.g. with AuthenticationRequest::forStepUp() of
     * sritterkh/openid-connect.
     */
    public function isInsufficientUserAuthentication(): bool
    {
        return $this->error === 'insufficient_user_authentication';
    }

    /**
     * Required authentication context classes ("acr_values", RFC 9470).
     *
     * @return list<string>
     */
    public function acrValues(): array
    {
        return array_values(array_filter(explode(' ', $this->parameters['acr_values'] ?? ''), static fn(string $value): bool => $value !== ''));
    }

    /**
     * Maximum age of the authentication in seconds ("max_age", RFC 9470), or null.
     */
    public function maxAge(): ?int
    {
        $maxAge = $this->parameters['max_age'] ?? null;

        return $maxAge !== null && ctype_digit($maxAge) ? (int) $maxAge : null;
    }

    public function parameter(string $name): ?string
    {
        return $this->parameters[strtolower($name)] ?? null;
    }
}
