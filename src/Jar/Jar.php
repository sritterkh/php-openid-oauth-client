<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Jar;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Extension\Extension;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;

/**
 * JWT-secured authorization requests (RFC 9101): the authorization request parameters travel in a request object
 * signed by the client, so they cannot be read from or changed in the browser unnoticed and the server knows they
 * come from the client.
 *
 * - With PAR (negotiated automatically), the request object is pushed to the server (RFC 9126, section 3).
 * - Otherwise it is passed by value ("request") or, with a {@see RequestObjectPublisher}, by reference
 *   ("request_uri").
 *
 * The request object is signed with the client's key (as for private_key_jwt) or, failing that, with its secret
 * (HMAC). The algorithm is negotiated from the active profiles ({@see \Sritterkh\OAuth\Profile\Setting::RequestObjectSigningAlgorithms}),
 * the server's "request_object_signing_alg_values_supported" and the available key.
 *
 * ```php
 * ->enable(Jar::byValue())
 * ->enable(Jar::byReference(new CacheRequestObjectPublisher($cache, 'https://www.example.com/request-objects/', $clock)))
 * ```
 */
final class Jar implements Extension
{
    public const KEY = 'jar';

    /**
     * @param KeyReference|null       $key       signing key; default: the key of the client authentication
     * @param SignatureAlgorithm|null $algorithm fixed algorithm, e.g. the registered "request_object_signing_alg"
     * @param bool                    $unsigned  send unsigned request objects ("alg": "none"); only for servers that
     *                                           demand them, as they protect nothing
     */
    private function __construct(
        public readonly ?RequestObjectPublisher $publisher,
        public readonly ?KeyReference $key,
        public readonly ?SignatureAlgorithm $algorithm,
        public readonly bool $unsigned,
    ) {}

    public static function byValue(?KeyReference $key = null, ?SignatureAlgorithm $algorithm = null): self
    {
        return new self(null, $key, $algorithm, false);
    }

    public static function byReference(RequestObjectPublisher $publisher, ?KeyReference $key = null, ?SignatureAlgorithm $algorithm = null): self
    {
        return new self($publisher, $key, $algorithm, false);
    }

    /**
     * Unsigned request objects ("alg": "none", OpenID Connect Core 1.0, section 6.1). They offer no integrity
     * protection and exist only for servers that require them; prefer signed ones.
     */
    public static function unsigned(?RequestObjectPublisher $publisher = null): self
    {
        return new self($publisher, null, null, true);
    }

    /**
     * Options of the array configuration: {"algorithm": "PS256", "key": "file:///path/key.pem", "key_passphrase":
     * "env://PASS"}. Passing by reference needs a publisher and therefore code.
     *
     * @param array<string, mixed> $options
     */
    public static function fromArray(array $options): self
    {
        $algorithm = $options['algorithm'] ?? null;
        $key = $options['key'] ?? null;
        $passphrase = $options['key_passphrase'] ?? null;
        $reference = \is_string($key) ? KeyReference::fromString($key) : null;
        if ($reference !== null && \is_string($passphrase)) {
            $reference = $reference->withPassphrase(SecretReference::fromString($passphrase));
        }

        return self::byValue(
            $reference,
            \is_string($algorithm) ? SignatureAlgorithm::from($algorithm) : null,
        );
    }

    public function key(): string
    {
        return self::KEY;
    }

    public function checkConfiguration(ClientConfiguration $configuration): array
    {
        if ($this->unsigned) {
            return [];
        }

        $violations = [];
        if (!RequestObjectSigner::hasCredentials($this, $configuration)) {
            $violations[] = 'Signed request objects need a key or a client secret.';
        }
        if ($this->algorithm !== null && !\in_array($this->algorithm, $configuration->policy->requestObjectSigningAlgorithms(), true)) {
            $violations[] = \sprintf('The request object algorithm "%s" is not allowed by the active profiles.', $this->algorithm->value);
        }

        return $violations;
    }

    public function checkMetadata(AuthorizationServerMetadata $metadata, ClientConfiguration $configuration): array
    {
        $violations = [];
        $pushed = $metadata->pushedAuthorizationRequestEndpoint() !== null;
        if (!$pushed && $this->publisher === null && $metadata->requestParameterSupported() === false) {
            $violations[] = 'The server does not accept request objects by value ("request_parameter_supported": false).';
        }
        if (!$pushed && $this->publisher !== null && $metadata->requestUriParameterSupported() === false) {
            $violations[] = 'The server does not accept request objects by reference ("request_uri_parameter_supported": false).';
        }

        $supported = $metadata->requestObjectSigningAlgValuesSupported();
        if ($this->unsigned) {
            if ($supported !== null && !\in_array('none', $supported, true)) {
                $violations[] = 'The server does not accept unsigned request objects.';
            }
        } elseif ($supported !== null && array_intersect($supported, \array_map(static fn(SignatureAlgorithm $algorithm): string => $algorithm->value, RequestObjectSigner::candidates($this, $configuration))) === []) {
            $violations[] = \sprintf('The server supports none of the request object algorithms the client can use (server: %s).', implode(', ', $supported));
        }

        return $violations;
    }

    public function contributors(ClientContext $context): iterable
    {
        yield new RequestObjectTransport($this, new RequestObjectSigner($this, $context));
    }
}
