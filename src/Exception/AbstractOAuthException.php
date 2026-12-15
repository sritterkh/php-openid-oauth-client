<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Exception;

use RuntimeException;
use Throwable;

/**
 * Common implementation of {@see OAuthException}.
 */
abstract class AbstractOAuthException extends RuntimeException implements OAuthException
{
    protected const GENERIC_PUBLIC_MESSAGE = 'The sign-in could not be completed. Please try again later.';

    /**
     * @param array<string, scalar|null> $context
     */
    public function __construct(
        string $message,
        private readonly ErrorCode $errorCode,
        private readonly array $context = [],
        ?Throwable $previous = null,
    ) {
        parent::__construct($message, 0, $previous);
    }

    final public function errorCode(): ErrorCode
    {
        return $this->errorCode;
    }

    public function isUserFacing(): bool
    {
        return false;
    }

    public function publicMessage(): string
    {
        return self::GENERIC_PUBLIC_MESSAGE;
    }

    final public function context(): array
    {
        return ['error_code' => $this->errorCode->value] + $this->context;
    }
}
