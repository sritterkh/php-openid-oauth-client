<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Http;

/**
 * An immutable form-encoded POST request to an authorization server endpoint (token, revocation, introspection, ...).
 *
 * Client authentication methods and extensions add parameters and headers before it is sent.
 */
final class FormRequest
{
    /**
     * @param array<string, string> $parameters
     * @param array<string, string> $headers
     */
    public function __construct(
        public readonly string $uri,
        public readonly array $parameters,
        public readonly array $headers = [],
    ) {}

    public function withParameter(string $name, string $value): self
    {
        return new self($this->uri, [...$this->parameters, $name => $value], $this->headers);
    }

    /**
     * @param array<string, string> $parameters
     */
    public function withParameters(array $parameters): self
    {
        return new self($this->uri, [...$this->parameters, ...$parameters], $this->headers);
    }

    public function withHeader(string $name, string $value): self
    {
        return new self($this->uri, $this->parameters, [...$this->headers, $name => $value]);
    }

    public function withUri(string $uri): self
    {
        return new self($uri, $this->parameters, $this->headers);
    }
}
