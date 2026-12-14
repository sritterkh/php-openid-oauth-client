<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Exception;

/**
 * The client configuration is incomplete or invalid. This is a programming or setup error, never a user error.
 */
final class ConfigurationException extends AbstractAuthwerkException
{
    /**
     * @param array<string, scalar|null> $context
     */
    public static function invalid(string $message, array $context = []): self
    {
        return new self($message, ErrorCode::ConfigurationInvalid, $context);
    }
}
