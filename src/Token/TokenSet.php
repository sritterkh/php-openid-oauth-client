<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Token;

use DateTimeImmutable;
use InvalidArgumentException;
use SensitiveParameter;
use Sritterkh\Jose\Exception\InvalidKeyException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;
use Sritterkh\OAuth\Exception\InvalidResponseException;

/**
 * The tokens of a successful token response (RFC 6749, section 5.1). Immutable.
 *
 * Persist with {@see toArray()} / {@see fromArray()}; treat the result as a secret.
 */
final class TokenSet
{
    /**
     * @param list<string>|null    $scopes     granted scopes; null if unknown
     * @param array<string, mixed> $parameters the complete token response, e.g. for "id_token"
     * @param Jwk|null             $proofKey   the private key the tokens are bound to (DPoP, RFC 9449); store the
     *                                         token set as confidentially as the tokens themselves
     */
    public function __construct(
        public readonly string $accessToken,
        public readonly string $tokenType,
        public readonly ?DateTimeImmutable $expiresAt = null,
        public readonly ?string $refreshToken = null,
        public readonly ?array $scopes = null,
        public readonly array $parameters = [],
        #[SensitiveParameter]
        public readonly ?Jwk $proofKey = null,
    ) {}

    /**
     * @param array<string, mixed> $response
     * @param list<string>|null    $requestedScopes per section 5.1, the granted scopes equal the requested ones if "scope" is absent
     *
     * @throws InvalidResponseException
     */
    public static function fromResponse(array $response, DateTimeImmutable $now, ?array $requestedScopes = null): self
    {
        $accessToken = $response['access_token'] ?? null;
        if (!\is_string($accessToken) || $accessToken === '') {
            throw InvalidResponseException::create('The token response contains no "access_token".');
        }

        $tokenType = $response['token_type'] ?? null;
        if (!\is_string($tokenType) || $tokenType === '') {
            throw InvalidResponseException::create('The token response contains no "token_type".');
        }

        $expiresIn = $response['expires_in'] ?? null;
        if (\is_string($expiresIn) && ctype_digit($expiresIn)) {
            $expiresIn = (int) $expiresIn; // tolerated: some servers send numbers as strings
        }
        if ($expiresIn !== null && (!\is_int($expiresIn) || $expiresIn < 0)) {
            throw InvalidResponseException::create('The "expires_in" of the token response is not a non-negative integer.');
        }

        $refreshToken = $response['refresh_token'] ?? null;
        if ($refreshToken !== null && (!\is_string($refreshToken) || $refreshToken === '')) {
            throw InvalidResponseException::create('The "refresh_token" of the token response is invalid.');
        }

        $scope = $response['scope'] ?? null;
        if ($scope !== null && !\is_string($scope)) {
            throw InvalidResponseException::create('The "scope" of the token response is not a string.');
        }

        return new self(
            $accessToken,
            $tokenType,
            $expiresIn === null ? null : $now->modify(\sprintf('+%d seconds', $expiresIn)),
            $refreshToken,
            $scope === null ? $requestedScopes : array_values(array_filter(explode(' ', $scope), static fn(string $item): bool => $item !== '')),
            $response,
        );
    }

    public function isBearer(): bool
    {
        return strcasecmp($this->tokenType, 'Bearer') === 0;
    }

    /**
     * Whether the access token is bound to {@see $proofKey} with DPoP (RFC 9449, section 5).
     */
    public function isDpop(): bool
    {
        return strcasecmp($this->tokenType, 'DPoP') === 0;
    }

    public function withProofKey(#[SensitiveParameter] Jwk $key): self
    {
        return new self($this->accessToken, $this->tokenType, $this->expiresAt, $this->refreshToken, $this->scopes, $this->parameters, $key);
    }

    /**
     * Whether the access token has expired or will within $leeway seconds. Unknown lifetimes never expire.
     */
    public function isExpired(DateTimeImmutable $now, int $leeway = 0): bool
    {
        return $this->expiresAt !== null && $now->modify(\sprintf('+%d seconds', $leeway)) >= $this->expiresAt;
    }

    public function hasScope(string $scope): bool
    {
        return \in_array($scope, $this->scopes ?? [], true);
    }

    /**
     * Any member of the token response, e.g. "id_token".
     */
    /**
     * The authorization details granted with the tokens (RFC 9396, section 7), or null if none were returned.
     *
     * @throws \Sritterkh\OAuth\Exception\InvalidResponseException if they are malformed
     */
    public function authorizationDetails(): ?AuthorizationDetails
    {
        return AuthorizationDetails::fromResponse($this->parameters['authorization_details'] ?? null);
    }

    public function parameter(string $name): mixed
    {
        return $this->parameters[$name] ?? null;
    }

    /**
     * Merges the result of a refresh: keeps the refresh token and scopes if the response does not contain new ones.
     */
    public function withRefreshed(self $refreshed): self
    {
        return new self(
            $refreshed->accessToken,
            $refreshed->tokenType,
            $refreshed->expiresAt,
            $refreshed->refreshToken ?? $this->refreshToken,
            $refreshed->scopes ?? $this->scopes,
            $refreshed->parameters,
            $refreshed->proofKey ?? $this->proofKey,
        );
    }

    /**
     * @return array{access_token: string, token_type: string, expires_at: int|null, refresh_token: string|null, scopes: list<string>|null, parameters: array<string, mixed>, proof_key?: array<string, mixed>}
     */
    public function toArray(): array
    {
        $data = [
            'access_token' => $this->accessToken,
            'token_type' => $this->tokenType,
            'expires_at' => $this->expiresAt?->getTimestamp(),
            'refresh_token' => $this->refreshToken,
            'scopes' => $this->scopes,
            'parameters' => $this->parameters,
        ];
        if ($this->proofKey !== null) {
            $data['proof_key'] = $this->proofKey->toArray();
        }

        return $data;
    }

    /**
     * @param array<array-key, mixed> $data the result of {@see toArray()}
     *
     * @throws InvalidArgumentException
     */
    public static function fromArray(array $data): self
    {
        $accessToken = $data['access_token'] ?? null;
        $tokenType = $data['token_type'] ?? null;
        $expiresAt = $data['expires_at'] ?? null;
        $refreshToken = $data['refresh_token'] ?? null;
        $scopes = $data['scopes'] ?? null;
        $parameters = $data['parameters'] ?? [];
        $proofKey = $data['proof_key'] ?? null;

        if (
            !\is_string($accessToken) || !\is_string($tokenType)
            || ($expiresAt !== null && !\is_int($expiresAt))
            || ($refreshToken !== null && !\is_string($refreshToken))
            || ($scopes !== null && (!\is_array($scopes) || !array_is_list($scopes) || array_filter($scopes, \is_string(...)) !== $scopes))
            || !\is_array($parameters)
            || ($proofKey !== null && !\is_array($proofKey))
        ) {
            throw new InvalidArgumentException('The data is not a serialised token set.');
        }

        /** @var array<string, mixed> $parameters */
        return new self(
            $accessToken,
            $tokenType,
            $expiresAt === null ? null : new DateTimeImmutable('@' . $expiresAt),
            $refreshToken,
            $scopes,
            $parameters,
            $proofKey === null ? null : self::proofKey($proofKey),
        );
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private static function proofKey(array $data): Jwk
    {
        try {
            /** @var array<string, mixed> $data */
            return Jwk::fromArray($data);
        } catch (InvalidKeyException $e) {
            throw new InvalidArgumentException('The data is not a serialised token set: the proof key is invalid.', 0, $e);
        }
    }

    /**
     * Keeps tokens out of debugging output.
     *
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return [
            'accessToken' => '***',
            'tokenType' => $this->tokenType,
            'expiresAt' => $this->expiresAt?->format(DATE_ATOM),
            'refreshToken' => $this->refreshToken === null ? null : '***',
            'scopes' => $this->scopes,
            'proofKey' => $this->proofKey === null ? null : '***',
        ];
    }
}
