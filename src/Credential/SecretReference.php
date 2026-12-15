<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Credential;

use SensitiveParameter;
use Sritterkh\OAuth\Exception\ConfigurationException;

/**
 * A reference to a secret (e.g. a client secret), resolved by a {@see KeyProvider} at runtime.
 *
 * - "env://VARIABLE"   environment variable
 * - "file:///path"     file content (trailing line breaks are removed)
 * - "plain:value"      the secret itself; use only if the framework stores it securely itself
 *
 * A scheme is mandatory, so a mistyped reference never ends up being used as the secret.
 */
final class SecretReference
{
    private function __construct(public readonly string $uri) {}

    /**
     * @throws ConfigurationException
     */
    public static function fromString(#[SensitiveParameter] string $uri): self
    {
        if (preg_match('/^(env:\/\/|file:\/\/|plain:)/', $uri) !== 1 && preg_match('/^[a-z][a-z0-9+.-]*:\/\//i', $uri) !== 1) {
            throw ConfigurationException::invalid('A secret reference must start with "env://", "file://", "plain:" or a custom scheme.');
        }

        return new self($uri);
    }

    public static function environment(string $variable): self
    {
        return new self('env://' . $variable);
    }

    public static function file(string $path): self
    {
        return new self('file://' . $path);
    }

    public static function plain(#[SensitiveParameter] string $secret): self
    {
        return new self('plain:' . $secret);
    }

    public function scheme(): string
    {
        return strtolower(substr($this->uri, 0, (int) strpos($this->uri, ':')));
    }

    public function describe(): string
    {
        return $this->scheme() === 'plain' ? 'plain:(redacted)' : $this->uri;
    }

    /**
     * @return array{uri: string}
     */
    public function __debugInfo(): array
    {
        return ['uri' => $this->describe()];
    }
}
