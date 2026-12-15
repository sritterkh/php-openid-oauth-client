<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Token;

/**
 * Token type hints for revocation (RFC 7009, section 2.1) and introspection (RFC 7662, section 2.1).
 */
enum TokenTypeHint: string
{
    case AccessToken = 'access_token';
    case RefreshToken = 'refresh_token';
}
