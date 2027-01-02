<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\AuthorizationCode;

use DateTimeImmutable;
use Sritterkh\OAuth\Exception\TransactionException;

/**
 * The state of a pending authorization request, kept by the framework until the callback arrives.
 *
 * It contains the PKCE verifier and other secrets. Store it server-side bound to the user agent (typically in the
 * session); if stored client-side, it must be encrypted and integrity-protected. Use {@see toArray()} and
 * {@see fromArray()} for persistence.
 */
final class AuthorizationTransaction
{
    public const VERSION = 1;

    /**
     * @param list<string>         $scopes
     * @param array<string, mixed> $data values contributed by built-in features and extensions
     */
    public function __construct(
        public readonly string $state,
        public readonly string $issuer,
        public readonly string $clientName,
        public readonly string $redirectUri,
        public readonly array $scopes,
        public readonly DateTimeImmutable $createdAt,
        public readonly DateTimeImmutable $expiresAt,
        public readonly array $data = [],
    ) {}

    public function isExpired(DateTimeImmutable $now): bool
    {
        return $now >= $this->expiresAt;
    }

    public function string(string $key): ?string
    {
        $value = $this->data[$key] ?? null;

        return \is_string($value) ? $value : null;
    }

    public function integer(string $key): ?int
    {
        $value = $this->data[$key] ?? null;

        return \is_int($value) ? $value : null;
    }

    /**
     * @return array{v: int, state: string, issuer: string, client: string, redirect_uri: string, scopes: list<string>, created_at: int, expires_at: int, data: array<string, mixed>}
     */
    public function toArray(): array
    {
        return [
            'v' => self::VERSION,
            'state' => $this->state,
            'issuer' => $this->issuer,
            'client' => $this->clientName,
            'redirect_uri' => $this->redirectUri,
            'scopes' => $this->scopes,
            'created_at' => $this->createdAt->getTimestamp(),
            'expires_at' => $this->expiresAt->getTimestamp(),
            'data' => $this->data,
        ];
    }

    /**
     * @param array<array-key, mixed> $data
     *
     * @throws TransactionException if the data is not a valid transaction (treated like an unknown transaction)
     */
    public static function fromArray(array $data): self
    {
        $strings = ['state', 'issuer', 'client', 'redirect_uri'];
        foreach ($strings as $key) {
            if (!\is_string($data[$key] ?? null)) {
                throw TransactionException::notFound();
            }
        }
        $scopes = $data['scopes'] ?? null;
        $extra = $data['data'] ?? null;
        if (
            ($data['v'] ?? null) !== self::VERSION
            || !\is_int($data['created_at'] ?? null)
            || !\is_int($data['expires_at'] ?? null)
            || !\is_array($scopes) || !array_is_list($scopes) || array_filter($scopes, \is_string(...)) !== $scopes
            || !\is_array($extra) || ($extra !== [] && array_is_list($extra))
        ) {
            throw TransactionException::notFound();
        }

        /** @var array{state: string, issuer: string, client: string, redirect_uri: string, created_at: int, expires_at: int} $data */
        /** @var array<string, mixed> $extra */
        return new self(
            $data['state'],
            $data['issuer'],
            $data['client'],
            $data['redirect_uri'],
            $scopes,
            new DateTimeImmutable('@' . $data['created_at']),
            new DateTimeImmutable('@' . $data['expires_at']),
            $extra,
        );
    }
}
