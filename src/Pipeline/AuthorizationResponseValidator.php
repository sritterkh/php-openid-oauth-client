<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Pipeline;

use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;

/**
 * Validates authorization responses before the authorization code is redeemed. Runs for error responses, too.
 */
interface AuthorizationResponseValidator
{
    /**
     * @param array<string, string> $parameters
     *
     * @throws OAuthException
     */
    public function validateAuthorizationResponse(array $parameters, AuthorizationTransaction $transaction): void;
}
