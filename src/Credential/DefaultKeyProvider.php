<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Credential;

use Sritterkh\Jose\Exception\InvalidKeyException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\Jose\Jwk\PemImporter;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ErrorCode;

/**
 * Resolves "file://", "env://", "inline:" and "plain:" references. Keys may be JWKs, JWK Sets or PEM; PEM keys without
 * key ID get their RFC 7638 thumbprint as "kid".
 */
final class DefaultKeyProvider implements KeyProvider
{
    public function keys(KeyReference $reference): JwkSet
    {
        $content = match ($reference->scheme()) {
            'file' => $this->readFile(substr($reference->uri, \strlen('file://')), $reference->describe()),
            'env' => $this->readEnvironment(substr($reference->uri, \strlen('env://')), $reference->describe()),
            'inline' => substr($reference->uri, \strlen('inline:')),
            default => throw ConfigurationException::invalid(\sprintf('The key reference scheme "%s" is not supported.', $reference->scheme())),
        };

        try {
            if (str_starts_with(ltrim($content), '-----BEGIN ')) {
                $passphrase = $reference->passphrase === null ? null : $this->secret($reference->passphrase);
                $key = PemImporter::import($content, $passphrase);
                $set = new JwkSet($key->keyId() === null ? $key->withKeyId($key->thumbprint()) : $key);
            } else {
                $decoded = json_decode($content, true);
                $set = \is_array($decoded) && \array_key_exists('keys', $decoded)
                    ? JwkSet::fromJson($content)
                    : new JwkSet(Jwk::fromJson($content));
            }
        } catch (InvalidKeyException $e) {
            throw new ConfigurationException(
                \sprintf('The key "%s" is not a valid JWK, JWK Set or PEM key: %s', $reference->describe(), $e->getMessage()),
                ErrorCode::ConfigurationInvalid,
                ['key' => $reference->describe()],
                $e,
            );
        }

        if (\count($set) === 0) {
            throw ConfigurationException::invalid(\sprintf('The key set "%s" contains no usable key.', $reference->describe()));
        }

        return $set;
    }

    public function secret(SecretReference $reference): string
    {
        $secret = match ($reference->scheme()) {
            'file' => rtrim($this->readFile(substr($reference->uri, \strlen('file://')), $reference->describe()), "\r\n"),
            'env' => $this->readEnvironment(substr($reference->uri, \strlen('env://')), $reference->describe()),
            'plain' => substr($reference->uri, \strlen('plain:')),
            default => throw ConfigurationException::invalid(\sprintf('The secret reference scheme "%s" is not supported.', $reference->scheme())),
        };

        if ($secret === '') {
            throw ConfigurationException::invalid(\sprintf('The secret "%s" is empty.', $reference->describe()));
        }

        return $secret;
    }

    private function readFile(string $path, string $description): string
    {
        if (!is_file($path) || !is_readable($path)) {
            throw ConfigurationException::invalid(\sprintf('The file of "%s" does not exist or is not readable.', $description));
        }

        $content = file_get_contents($path);
        if ($content === false) {
            throw ConfigurationException::invalid(\sprintf('The file of "%s" could not be read.', $description)); // @codeCoverageIgnore
        }

        return $content;
    }

    private function readEnvironment(string $variable, string $description): string
    {
        $value = getenv($variable);
        if (!\is_string($value) || $value === '') {
            throw ConfigurationException::invalid(\sprintf('The environment variable of "%s" is not set.', $description));
        }

        return $value;
    }
}
