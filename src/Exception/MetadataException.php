<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Exception;

/**
 * Authorization server metadata is invalid, e.g. the "issuer" does not match (RFC 8414, section 3.3).
 */
final class MetadataException extends AbstractAuthwerkException
{
    /**
     * @param array<string, scalar|null> $context
     */
    public static function invalid(string $message, array $context = []): self
    {
        return new self($message, ErrorCode::MetadataInvalid, $context);
    }
}
