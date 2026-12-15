<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\AuthorizationCode;

/**
 * The result of starting an authorization: the URL to redirect the user agent to, and the transaction the
 * framework must store until the callback arrives.
 */
final class AuthorizationRedirect
{
    public function __construct(
        public readonly string $url,
        public readonly AuthorizationTransaction $transaction,
    ) {}
}
