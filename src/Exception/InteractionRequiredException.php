<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Exception;

/**
 * The authorization server requires user interaction (login, consent or account selection), e.g. after prompt=none.
 */
final class InteractionRequiredException extends ProtocolErrorException
{
    public function isUserFacing(): bool
    {
        return true;
    }

    public function publicMessage(): string
    {
        return 'Please sign in again.';
    }
}
