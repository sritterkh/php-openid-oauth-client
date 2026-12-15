<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Bearer;

/**
 * One authentication challenge of a WWW-Authenticate header (RFC 9110, section 11.6.1).
 */
final class Challenge
{
    /**
     * @param array<string, string> $parameters parameter names are lower-cased
     */
    public function __construct(
        public readonly string $scheme,
        public readonly array $parameters = [],
        public readonly ?string $token68 = null,
    ) {}

    public function is(string $scheme): bool
    {
        return strcasecmp($this->scheme, $scheme) === 0;
    }

    public function parameter(string $name): ?string
    {
        return $this->parameters[strtolower($name)] ?? null;
    }
}
