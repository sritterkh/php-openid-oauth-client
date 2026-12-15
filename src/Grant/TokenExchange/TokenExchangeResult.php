<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Grant\TokenExchange;

use Authwerk\OAuth\Token\TokenSet;

/**
 * The issued token (in {@see TokenSet::$accessToken}, whatever its type) and its type (RFC 8693, section 2.2.1).
 */
final class TokenExchangeResult
{
    public function __construct(
        public readonly TokenSet $tokens,
        public readonly string $issuedTokenType,
    ) {}

    public function token(): string
    {
        return $this->tokens->accessToken;
    }
}
