<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Registration;

use DateTimeImmutable;
use InvalidArgumentException;
use SensitiveParameter;
use Sritterkh\OAuth\Exception\InvalidResponseException;

/**
 * The result of a dynamic client registration (RFC 7591, section 3.2.1). Store client ID and secret like any other
 * credentials; the registration access token is only needed for RFC 7592, which is not supported.
 */
final class RegisteredClient
{
    /**
     * @param array<string, mixed> $metadata all client metadata as registered by the server
     */
    public function __construct(
        public readonly string $clientId,
        #[SensitiveParameter]
        public readonly ?string $clientSecret,
        public readonly ?DateTimeImmutable $clientSecretExpiresAt,
        public readonly array $metadata,
    ) {}

    /**
     * @param array<string, mixed> $response
     *
     * @throws InvalidResponseException
     */
    public static function fromResponse(array $response): self
    {
        $clientId = $response['client_id'] ?? null;
        if (!\is_string($clientId) || $clientId === '') {
            throw InvalidResponseException::create('The registration response contains no "client_id".');
        }
        $secret = $response['client_secret'] ?? null;
        if ($secret !== null && (!\is_string($secret) || $secret === '')) {
            throw InvalidResponseException::create('The "client_secret" of the registration response is invalid.');
        }
        $expiresAt = $response['client_secret_expires_at'] ?? null;
        if ($secret !== null && !\is_int($expiresAt)) {
            throw InvalidResponseException::create('The registration response must contain "client_secret_expires_at" with a client secret.');
        }

        return new self(
            $clientId,
            $secret,
            \is_int($expiresAt) && $expiresAt > 0 ? new DateTimeImmutable('@' . $expiresAt) : null,
            array_diff_key($response, ['client_secret' => true, 'registration_access_token' => true]),
        );
    }

    public function metadata(string $name): mixed
    {
        return $this->metadata[$name] ?? null;
    }

    /**
     * @return array{client_id: string, client_secret: string|null, client_secret_expires_at: int|null, metadata: array<string, mixed>}
     */
    public function toArray(): array
    {
        return [
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'client_secret_expires_at' => $this->clientSecretExpiresAt?->getTimestamp(),
            'metadata' => $this->metadata,
        ];
    }

    /**
     * @param array<array-key, mixed> $data
     */
    public static function fromArray(array $data): self
    {
        $secret = $data['client_secret'] ?? null;
        $expires = $data['client_secret_expires_at'] ?? null;
        $metadata = $data['metadata'] ?? null;
        if (!\is_string($data['client_id'] ?? null) || ($secret !== null && !\is_string($secret)) || ($expires !== null && !\is_int($expires)) || !\is_array($metadata)) {
            throw new InvalidArgumentException('The data is not a serialised registered client.');
        }

        /** @var array<string, mixed> $metadata */
        return new self($data['client_id'], $secret, $expires === null ? null : new DateTimeImmutable('@' . $expires), $metadata);
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['client_secret' => $this->clientSecret === null ? null : '***'] + array_diff_key($this->toArray(), ['client_secret' => true]);
    }
}
