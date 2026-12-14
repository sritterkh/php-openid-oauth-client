<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Pipeline;

use Authwerk\OAuth\Exception\AuthwerkException;
use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;

/**
 * Validates authorization responses before the authorization code is redeemed. Runs for error responses, too.
 */
interface AuthorizationResponseValidator
{
    /**
     * @param array<string, string> $parameters
     *
     * @throws AuthwerkException
     */
    public function validateAuthorizationResponse(array $parameters, AuthorizationTransaction $transaction): void;
}
