<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\AuthorizationCode;

use Sritterkh\OAuth\Token\TokenSet;

/**
 * The tokens obtained for an authorization code, together with the transaction they belong to.
 */
final class AuthorizationCodeResult
{
    /**
     * @param array<string, string> $responseParameters the authorization response without the code, e.g. "session_state"
     */
    public function __construct(
        public readonly TokenSet $tokens,
        public readonly AuthorizationTransaction $transaction,
        public readonly array $responseParameters = [],
    ) {}
}
