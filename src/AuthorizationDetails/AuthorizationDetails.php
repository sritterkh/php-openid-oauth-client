<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\AuthorizationDetails;

use InvalidArgumentException;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Profile\Violation;

/**
 * Rich authorization requests (RFC 9396): fine-grained permissions such as "transfer 45 EUR to this account",
 * requested in the "authorization_details" parameter and returned with the tokens.
 *
 * ```php
 * $details = AuthorizationDetails::of(['type' => 'payment_initiation', 'instructedAmount' => ['currency' => 'EUR', 'amount' => '45.00']]);
 * ```
 */
final class AuthorizationDetails
{
    /**
     * @param list<array<string, mixed>> $details
     */
    private function __construct(public readonly array $details) {}

    /**
     * @param array<string, mixed> ...$details each with a string "type"
     *
     * @throws InvalidArgumentException if a detail has no type
     */
    public static function of(array ...$details): self
    {
        if ($details === []) {
            throw new InvalidArgumentException('At least one authorization detail is required.');
        }
        foreach ($details as $detail) {
            if (!\is_string($detail['type'] ?? null) || $detail['type'] === '') {
                throw new InvalidArgumentException('Every authorization detail needs a "type" (RFC 9396, section 2).');
            }
        }

        return new self(array_values($details));
    }

    /**
     * The authorization details of a token or introspection response, or null if it has none.
     *
     * @throws InvalidResponseException if the value is not a list of objects with a type
     */
    public static function fromResponse(mixed $value): ?self
    {
        if ($value === null) {
            return null;
        }
        if (\is_string($value)) {
            $value = json_decode($value, true);
        }
        if (!\is_array($value) || !array_is_list($value) || $value === []) {
            throw InvalidResponseException::create('"authorization_details" in the response is not a list of authorization details.');
        }
        $details = [];
        foreach ($value as $detail) {
            if (!\is_array($detail) || !\is_string($detail['type'] ?? null)) {
                throw InvalidResponseException::create('An authorization detail in the response has no type.');
            }
            $members = [];
            foreach ($detail as $name => $member) {
                $members[(string) $name] = $member;
            }
            $details[] = $members;
        }

        return new self($details);
    }

    /**
     * @return list<string>
     */
    public function types(): array
    {
        return array_values(array_unique(\array_map(self::typeOf(...), $this->details)));
    }

    /**
     * Details of one type, e.g. to check what was actually granted.
     *
     * @return list<array<string, mixed>>
     */
    public function ofType(string $type): array
    {
        return array_values(array_filter($this->details, static fn(array $detail): bool => self::typeOf($detail) === $type));
    }

    /**
     * @param array<string, mixed> $detail
     */
    private static function typeOf(array $detail): string
    {
        return \is_string($detail['type'] ?? null) ? $detail['type'] : '';
    }

    /**
     * The value of the "authorization_details" request parameter.
     */
    public function toJson(): string
    {
        return json_encode($this->details, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE);
    }

    /**
     * @throws ProviderIncompatibleException if the server lists its supported types and some are missing
     */
    public function assertSupportedBy(AuthorizationServerMetadata $metadata): void
    {
        $supported = $metadata->get('authorization_details_types_supported');
        if (!\is_array($supported)) {
            return;
        }
        $unsupported = array_diff($this->types(), array_filter($supported, \is_string(...)));
        if ($unsupported !== []) {
            throw new ProviderIncompatibleException($metadata->issuer, [
                new Violation('authorization_details', \sprintf('The server does not support the authorization details types: %s.', implode(', ', $unsupported))),
            ]);
        }
    }
}
