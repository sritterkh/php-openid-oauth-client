<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Exception;

/**
 * The issuer of a response does not match the expected authorization server (mix-up attack defence, RFC 9207).
 */
final class IssuerMismatchException extends SecurityValidationException
{
    public static function create(string $expected, ?string $actual, string $where): self
    {
        return new self(
            $actual === null
                ? \sprintf('The %s does not contain the required issuer identifier (expected "%s").', $where, $expected)
                : \sprintf('The issuer "%s" in the %s does not match the expected issuer "%s".', $actual, $where, $expected),
            ErrorCode::IssuerMismatch,
            ['expected_issuer' => $expected, 'actual_issuer' => $actual],
        );
    }
}
