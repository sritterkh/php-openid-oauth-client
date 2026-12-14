<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Exception;

use Throwable;

/**
 * Implemented by every exception thrown by the Authwerk OAuth and OpenID Connect layers.
 *
 * Frameworks catch this interface at their integration boundary and map it to their own error handling:
 * {@see errorCode()} is stable and machine-readable, {@see publicMessage()} is safe to show to end users,
 * {@see context()} contains details for logging (never tokens, codes, secrets or keys).
 */
interface AuthwerkException extends Throwable
{
    public function errorCode(): ErrorCode;

    /**
     * Whether the end user can do something about the error (e.g. they denied consent), as opposed to a
     * configuration, provider or security problem.
     */
    public function isUserFacing(): bool;

    public function publicMessage(): string;

    /**
     * @return array<string, scalar|null>
     */
    public function context(): array;
}
