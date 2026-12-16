<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Http;

/**
 * An immutable form-encoded POST request to an authorization server endpoint (token, revocation, introspection, ...).
 *
 * Client authentication methods and extensions add parameters and headers before it is sent.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class FormRequest
{
    /**
     * @param array<string, string>       $parameters
     * @param array<string, string>       $headers
     * @param array<string, list<string>> $repeatedParameters parameters occurring several times, e.g. "resource"
     */
    public function __construct(
        public readonly string $uri,
        public readonly array $parameters,
        public readonly array $headers = [],
        public readonly array $repeatedParameters = [],
    ) {}

    public function withParameter(string $name, string $value): self
    {
        return new self($this->uri, [...$this->parameters, $name => $value], $this->headers, $this->repeatedParameters);
    }

    /**
     * @param array<string, string> $parameters
     */
    public function withParameters(array $parameters): self
    {
        return new self($this->uri, [...$this->parameters, ...$parameters], $this->headers, $this->repeatedParameters);
    }

    /**
     * A parameter with several values, sent as "name=a&name=b" (e.g. "resource", RFC 8707; "audience", RFC 8693).
     *
     * @param list<string> $values
     */
    public function withRepeatedParameter(string $name, array $values): self
    {
        return new self($this->uri, $this->parameters, $this->headers, [...$this->repeatedParameters, $name => $values]);
    }

    public function withHeader(string $name, string $value): self
    {
        return new self($this->uri, $this->parameters, [...$this->headers, $name => $value], $this->repeatedParameters);
    }

    public function withUri(string $uri): self
    {
        return new self($uri, $this->parameters, $this->headers, $this->repeatedParameters);
    }

    /**
     * The application/x-www-form-urlencoded body.
     */
    public function body(): string
    {
        $pairs = [http_build_query($this->parameters, '', '&', \PHP_QUERY_RFC1738)];
        foreach ($this->repeatedParameters as $name => $values) {
            foreach ($values as $value) {
                $pairs[] = urlencode($name) . '=' . urlencode($value);
            }
        }

        return implode('&', array_filter($pairs, static fn(string $pair): bool => $pair !== ''));
    }
}
