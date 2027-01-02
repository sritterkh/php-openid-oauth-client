<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Introspection;

use DateTimeImmutable;

/**
 * The result of a token introspection (RFC 7662, section 2.2).
 */
final class IntrospectionResult
{
    /**
     * @param array<string, mixed> $claims the complete response
     */
    public function __construct(
        public readonly bool $active,
        public readonly array $claims,
    ) {}

    /**
     * Active according to the server and, defensively, not expired or not yet valid by its own time claims.
     */
    public function isActive(DateTimeImmutable $now): bool
    {
        $exp = $this->claims['exp'] ?? null;
        $nbf = $this->claims['nbf'] ?? null;

        return $this->active
            && (!\is_int($exp) || $exp > $now->getTimestamp())
            && (!\is_int($nbf) || $nbf <= $now->getTimestamp());
    }

    /**
     * @return list<string>
     */
    public function scopes(): array
    {
        $scope = $this->string('scope');

        return $scope === null ? [] : array_values(array_filter(explode(' ', $scope), static fn(string $item): bool => $item !== ''));
    }

    public function clientId(): ?string
    {
        return $this->string('client_id');
    }

    public function username(): ?string
    {
        return $this->string('username');
    }

    public function subject(): ?string
    {
        return $this->string('sub');
    }

    public function issuer(): ?string
    {
        return $this->string('iss');
    }

    public function tokenType(): ?string
    {
        return $this->string('token_type');
    }

    public function expiresAt(): ?DateTimeImmutable
    {
        $exp = $this->claims['exp'] ?? null;

        return \is_int($exp) ? new DateTimeImmutable('@' . $exp) : null;
    }

    /**
     * @return list<string>
     */
    public function audience(): array
    {
        $aud = $this->claims['aud'] ?? null;
        if (\is_string($aud)) {
            return [$aud];
        }

        return \is_array($aud) ? array_values(array_filter($aud, \is_string(...))) : [];
    }

    public function claim(string $name): mixed
    {
        return $this->claims[$name] ?? null;
    }

    private function string(string $name): ?string
    {
        $value = $this->claims[$name] ?? null;

        return \is_string($value) ? $value : null;
    }
}
