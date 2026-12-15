<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Exception;

/**
 * A response of the authorization server is syntactically valid but violates the protocol (e.g. a token response
 * without "access_token", an unexpected "token_type", a missing authorization code).
 */
final class InvalidResponseException extends SecurityValidationException
{
    /**
     * @param array<string, scalar|null> $context
     */
    public static function create(string $message, array $context = []): self
    {
        return new self($message, ErrorCode::InvalidResponse, $context);
    }
}
