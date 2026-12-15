<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\TokenExchange;

use InvalidArgumentException;
use SensitiveParameter;
use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;

/**
 * A token exchange request (RFC 8693, section 2.1): exchange the token of a subject — and for delegation, an actor —
 * for a token for another audience or with other scopes.
 *
 * ```php
 * $request = TokenExchangeRequest::forSubject($userAccessToken, TokenType::ACCESS_TOKEN)
 *     ->withAudience('https://api.example.com')
 *     ->withScopes('orders:read');
 * ```
 */
final class TokenExchangeRequest
{
    /**
     * @param list<string> $resources
     * @param list<string> $audiences
     * @param list<string> $scopes
     */
    private function __construct(
        #[SensitiveParameter]
        public readonly string $subjectToken,
        public readonly string $subjectTokenType,
        #[SensitiveParameter]
        public readonly ?string $actorToken = null,
        public readonly ?string $actorTokenType = null,
        public readonly ?string $requestedTokenType = null,
        public readonly array $resources = [],
        public readonly array $audiences = [],
        public readonly array $scopes = [],
        public readonly ?AuthorizationDetails $authorizationDetails = null,
    ) {}

    public static function forSubject(#[SensitiveParameter] string $subjectToken, string $subjectTokenType = TokenType::ACCESS_TOKEN): self
    {
        if ($subjectToken === '' || $subjectTokenType === '') {
            throw new InvalidArgumentException('Subject token and type must not be empty.');
        }

        return new self($subjectToken, $subjectTokenType);
    }

    /**
     * Delegation: the actor (e.g. this service) acts on behalf of the subject (section 1.1).
     */
    public function withActor(#[SensitiveParameter] string $actorToken, string $actorTokenType = TokenType::ACCESS_TOKEN): self
    {
        return new self($this->subjectToken, $this->subjectTokenType, $actorToken, $actorTokenType, $this->requestedTokenType, $this->resources, $this->audiences, $this->scopes, $this->authorizationDetails);
    }

    public function withRequestedTokenType(string $tokenType): self
    {
        return new self($this->subjectToken, $this->subjectTokenType, $this->actorToken, $this->actorTokenType, $tokenType, $this->resources, $this->audiences, $this->scopes, $this->authorizationDetails);
    }

    /**
     * Absolute URIs of the resources the token is for.
     */
    public function withResource(string ...$resources): self
    {
        foreach ($resources as $resource) {
            if (preg_match('#^[a-z][a-z0-9+.-]*://[^\s\#]+$#i', $resource) !== 1) {
                throw new InvalidArgumentException(\sprintf('The resource "%s" must be an absolute URI without fragment.', $resource));
            }
        }

        return new self($this->subjectToken, $this->subjectTokenType, $this->actorToken, $this->actorTokenType, $this->requestedTokenType, [...$this->resources, ...array_values($resources)], $this->audiences, $this->scopes, $this->authorizationDetails);
    }

    /**
     * Logical names of the targets the token is for.
     */
    public function withAudience(string ...$audiences): self
    {
        return new self($this->subjectToken, $this->subjectTokenType, $this->actorToken, $this->actorTokenType, $this->requestedTokenType, $this->resources, [...$this->audiences, ...array_values($audiences)], $this->scopes, $this->authorizationDetails);
    }

    public function withScopes(string ...$scopes): self
    {
        return new self($this->subjectToken, $this->subjectTokenType, $this->actorToken, $this->actorTokenType, $this->requestedTokenType, $this->resources, $this->audiences, array_values($scopes), $this->authorizationDetails);
    }

    public function withAuthorizationDetails(AuthorizationDetails $details): self
    {
        return new self($this->subjectToken, $this->subjectTokenType, $this->actorToken, $this->actorTokenType, $this->requestedTokenType, $this->resources, $this->audiences, $this->scopes, $details);
    }

    /**
     * The single-valued form parameters.
     *
     * @return array<string, string>
     */
    public function parameters(): array
    {
        return array_filter([
            'grant_type' => TokenExchangeGrant::GRANT_TYPE,
            'subject_token' => $this->subjectToken,
            'subject_token_type' => $this->subjectTokenType,
            'actor_token' => $this->actorToken,
            'actor_token_type' => $this->actorTokenType,
            'requested_token_type' => $this->requestedTokenType,
            'scope' => $this->scopes === [] ? null : implode(' ', $this->scopes),
            'authorization_details' => $this->authorizationDetails?->toJson(),
        ], static fn(?string $value): bool => $value !== null);
    }

    /**
     * "resource" and "audience", which may occur several times.
     *
     * @return array<string, list<string>>
     */
    public function repeatedParameters(): array
    {
        return array_filter(['resource' => $this->resources, 'audience' => $this->audiences], static fn(array $values): bool => $values !== []);
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['subject_token' => '***', 'actor_token' => $this->actorToken === null ? null : '***'] + array_diff_key($this->parameters(), ['subject_token' => true, 'actor_token' => true]);
    }
}
