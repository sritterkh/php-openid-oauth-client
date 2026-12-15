<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Exception;

/**
 * The authorization code or refresh token is invalid, expired or revoked. For refresh tokens: re-authenticate the user.
 */
final class InvalidGrantException extends ProtocolErrorException {}
