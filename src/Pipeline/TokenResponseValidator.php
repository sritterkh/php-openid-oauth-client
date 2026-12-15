<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Pipeline;

use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Http\JsonResponse;

/**
 * Validates successful token responses (e.g. the ID token in OpenID Connect).
 */
interface TokenResponseValidator
{
    /**
     * @throws OAuthException
     */
    public function validateTokenResponse(JsonResponse $response, ?AuthorizationTransaction $transaction): void;
}
