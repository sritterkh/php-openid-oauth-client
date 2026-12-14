<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Exception;

/**
 * No pending authorization transaction matches the callback (unknown or reused "state"), or it has expired.
 *
 * Typical causes: the user opened the callback URL twice, used the back button, or the session expired. Integrations
 * usually restart the login.
 */
final class TransactionException extends AbstractAuthwerkException
{
    public static function notFound(): self
    {
        return new self('No pending authorization transaction matches the "state" of the response.', ErrorCode::TransactionNotFound);
    }

    public static function expired(): self
    {
        return new self('The authorization transaction has expired.', ErrorCode::TransactionExpired);
    }

    public function isUserFacing(): bool
    {
        return true;
    }

    public function publicMessage(): string
    {
        return 'Your sign-in session has expired. Please start the sign-in again.';
    }
}
