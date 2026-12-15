<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Exception;

/**
 * The authorization was denied, for example because consent was not given.
 */
final class AccessDeniedException extends ProtocolErrorException
{
    public function isUserFacing(): bool
    {
        return true;
    }

    public function publicMessage(): string
    {
        return 'You declined the sign-in or the request was not authorized.';
    }
}
