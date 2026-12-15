<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\DeviceAuthorization;

use DateTimeImmutable;
use InvalidArgumentException;
use SensitiveParameter;
use Sritterkh\OAuth\Exception\InvalidResponseException;

/**
 * A pending device authorization (RFC 8628, section 3.2): show the user code and verification URI to the user, then
 * poll. Keep it between polls with {@see toArray()}; the device code must stay confidential.
 */
final class DeviceAuthorization
{
    /** Default polling interval in seconds (section 3.2). */
    public const DEFAULT_INTERVAL = 5;

    public function __construct(
        #[SensitiveParameter]
        public readonly string $deviceCode,
        public readonly string $userCode,
        public readonly string $verificationUri,
        public readonly ?string $verificationUriComplete,
        public readonly DateTimeImmutable $expiresAt,
        public readonly int $interval = self::DEFAULT_INTERVAL,
    ) {}

    /**
     * @param array<string, mixed> $response
     *
     * @throws InvalidResponseException
     */
    public static function fromResponse(array $response, DateTimeImmutable $now): self
    {
        $deviceCode = self::requiredString($response, 'device_code');
        $userCode = self::requiredString($response, 'user_code');
        $verificationUri = self::requiredString($response, 'verification_uri');
        $expiresIn = $response['expires_in'] ?? null;
        if (!\is_int($expiresIn) || $expiresIn <= 0) {
            throw InvalidResponseException::create('The "expires_in" of the device authorization response is not a positive integer.');
        }
        $interval = $response['interval'] ?? self::DEFAULT_INTERVAL;
        if (!\is_int($interval) || $interval < 1) {
            throw InvalidResponseException::create('The "interval" of the device authorization response is not a positive integer.');
        }
        $complete = $response['verification_uri_complete'] ?? null;

        return new self(
            $deviceCode,
            $userCode,
            $verificationUri,
            \is_string($complete) && $complete !== '' ? $complete : null,
            $now->modify(\sprintf('+%d seconds', $expiresIn)),
            $interval,
        );
    }

    /**
     * @param array<string, mixed> $response
     *
     * @throws InvalidResponseException
     */
    private static function requiredString(array $response, string $member): string
    {
        $value = $response[$member] ?? null;
        if (!\is_string($value) || $value === '') {
            throw InvalidResponseException::create(\sprintf('The device authorization response contains no "%s".', $member));
        }

        return $value;
    }

    public function isExpired(DateTimeImmutable $now): bool
    {
        return $now >= $this->expiresAt;
    }

    /**
     * A copy with a longer interval, after the server asked to slow down (section 3.5: +5 seconds).
     */
    public function slowedDown(): self
    {
        return new self($this->deviceCode, $this->userCode, $this->verificationUri, $this->verificationUriComplete, $this->expiresAt, $this->interval + 5);
    }

    /**
     * @return array{device_code: string, user_code: string, verification_uri: string, verification_uri_complete: string|null, expires_at: int, interval: int}
     */
    public function toArray(): array
    {
        return [
            'device_code' => $this->deviceCode,
            'user_code' => $this->userCode,
            'verification_uri' => $this->verificationUri,
            'verification_uri_complete' => $this->verificationUriComplete,
            'expires_at' => $this->expiresAt->getTimestamp(),
            'interval' => $this->interval,
        ];
    }

    /**
     * @param array<array-key, mixed> $data
     *
     * @throws InvalidArgumentException
     */
    public static function fromArray(array $data): self
    {
        $complete = $data['verification_uri_complete'] ?? null;
        if (
            !\is_string($data['device_code'] ?? null) || !\is_string($data['user_code'] ?? null) || !\is_string($data['verification_uri'] ?? null)
            || !\is_int($data['expires_at'] ?? null) || !\is_int($data['interval'] ?? null) || ($complete !== null && !\is_string($complete))
        ) {
            throw new InvalidArgumentException('The data is not a serialised device authorization.');
        }

        return new self($data['device_code'], $data['user_code'], $data['verification_uri'], $complete, new DateTimeImmutable('@' . $data['expires_at']), $data['interval']);
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['device_code' => '***'] + $this->toArray();
    }
}
