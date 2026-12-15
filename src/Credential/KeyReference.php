<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Credential;

use SensitiveParameter;
use Sritterkh\OAuth\Exception\ConfigurationException;

/**
 * A reference to a JWK or JWK Set, resolved by a {@see KeyProvider} at runtime.
 *
 * Configurations only contain references, never key material, so they can be stored and serialised safely.
 * Supported by the {@see DefaultKeyProvider}:
 *
 * - "file:///path/to/key.json"  file containing a JWK, a JWK Set or PEM (key, certificate or key + certificate chain)
 * - "env://VARIABLE"            environment variable with the same content
 * - "inline:..."                the content itself (for tests and frameworks that store keys encrypted themselves)
 *
 * Encrypted PEM private keys need a passphrase, see {@see withPassphrase()}.
 *
 * Frameworks can provide their own schemes (e.g. a secret vault) through a custom {@see KeyProvider}.
 */
final class KeyReference
{
    private function __construct(
        public readonly string $uri,
        public readonly ?SecretReference $passphrase = null,
    ) {}

    /**
     * @throws ConfigurationException
     */
    public static function fromString(#[SensitiveParameter] string $uri): self
    {
        if (preg_match('/^[a-z][a-z0-9+.-]*:/i', $uri) !== 1) {
            throw ConfigurationException::invalid('A key reference must start with a scheme, e.g. "file://", "env://" or "inline:".');
        }

        return new self($uri);
    }

    public static function file(string $path): self
    {
        return new self('file://' . $path);
    }

    public static function environment(string $variable): self
    {
        return new self('env://' . $variable);
    }

    public static function inline(#[SensitiveParameter] string $json): self
    {
        return new self('inline:' . $json);
    }

    /**
     * Returns a copy with a passphrase for encrypted PEM private keys.
     */
    public function withPassphrase(SecretReference $passphrase): self
    {
        return new self($this->uri, $passphrase);
    }

    public function scheme(): string
    {
        return strtolower(substr($this->uri, 0, (int) strpos($this->uri, ':')));
    }

    /**
     * A description safe for logs and error messages (inline key material is never included).
     */
    public function describe(): string
    {
        return $this->scheme() === 'inline' ? 'inline:(redacted)' : $this->uri;
    }

    /**
     * @return array{uri: string}
     */
    public function __debugInfo(): array
    {
        return ['uri' => $this->describe()];
    }
}
