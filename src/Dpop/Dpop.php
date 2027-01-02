<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Dpop;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Extension\Extension;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;

/**
 * Demonstrating Proof of Possession (RFC 9449): access and refresh tokens are bound to a key of the client, so a
 * stolen token is useless without the private key.
 *
 * - A new key pair is generated for every authorization (or a configured key is used). The authorization code is
 *   bound to it ("dpop_jkt"), every token request carries a proof, and the key travels with the {@see \Sritterkh\OAuth\Token\TokenSet}.
 * - Server nonces (section 8) are handled transparently: the request is repeated once with the new nonce.
 * - Resource requests: {@see \Sritterkh\OAuth\Resource\ResourceClient} sends "Authorization: DPoP" with a proof.
 *
 * ```php
 * ->enable(Dpop::create())
 * ```
 */
final class Dpop implements Extension
{
    public const KEY = 'dpop';

    /**
     * @param KeyReference|null       $key       a fixed key instead of one per authorization
     * @param SignatureAlgorithm|null $algorithm a fixed algorithm instead of the negotiated one
     * @param bool                    $required  reject token responses that are not DPoP-bound (otherwise bearer
     *                                           tokens of servers without DPoP support are accepted)
     */
    private function __construct(
        public readonly ?KeyReference $key,
        public readonly ?SignatureAlgorithm $algorithm,
        public readonly bool $required,
    ) {}

    public static function create(?SignatureAlgorithm $algorithm = null): self
    {
        return new self(null, $algorithm, true);
    }

    public static function withKey(KeyReference $key, ?SignatureAlgorithm $algorithm = null): self
    {
        return new self($key, $algorithm, true);
    }

    /**
     * DPoP where the server supports it, bearer tokens elsewhere.
     */
    public static function optional(?SignatureAlgorithm $algorithm = null): self
    {
        return new self(null, $algorithm, false);
    }

    /**
     * Options of the array configuration: {"algorithm": "ES256", "key": "file:///keys/dpop.json", "required": true}.
     *
     * @param array<string, mixed> $options
     */
    public static function fromArray(array $options): self
    {
        $algorithm = $options['algorithm'] ?? null;
        $key = $options['key'] ?? null;

        return new self(
            \is_string($key) ? KeyReference::fromString($key) : null,
            \is_string($algorithm) ? SignatureAlgorithm::from($algorithm) : null,
            ($options['required'] ?? true) !== false,
        );
    }

    public function key(): string
    {
        return self::KEY;
    }

    public function checkConfiguration(ClientConfiguration $configuration): array
    {
        if ($this->algorithm === null) {
            return [];
        }
        if ($this->algorithm->isSymmetric()) {
            return [\sprintf('DPoP proofs need an asymmetric algorithm, not "%s" (RFC 9449, section 4.2).', $this->algorithm->value)];
        }
        if (!\in_array($this->algorithm, $configuration->policy->dpopSigningAlgorithms(), true)) {
            return [\sprintf('The DPoP algorithm "%s" is not allowed by the active profiles.', $this->algorithm->value)];
        }

        return [];
    }

    public function checkMetadata(AuthorizationServerMetadata $metadata, ClientConfiguration $configuration): array
    {
        $supported = $metadata->dpopSigningAlgValuesSupported();
        if ($supported === null) {
            return [];
        }
        $usable = \array_map(static fn(SignatureAlgorithm $algorithm): string => $algorithm->value, $this->candidates($configuration));

        return array_intersect($usable, $supported) === []
            ? [\sprintf('The server supports none of the allowed DPoP algorithms (server: %s).', implode(', ', $supported))]
            : [];
    }

    public function contributors(ClientContext $context): iterable
    {
        yield new DpopBinding($this, $context, new DpopProofs($context->environment));
    }

    /**
     * @return list<SignatureAlgorithm> in order of preference
     */
    public function candidates(ClientConfiguration $configuration): array
    {
        return $this->algorithm !== null
            ? [$this->algorithm]
            : array_values(array_filter($configuration->policy->dpopSigningAlgorithms(), static fn(SignatureAlgorithm $algorithm): bool => !$algorithm->isSymmetric()));
    }
}
