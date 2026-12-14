<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Pipeline;

use Authwerk\OAuth\Exception\AuthwerkException;
use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Authwerk\OAuth\Http\JsonResponse;

/**
 * Validates successful token responses (e.g. the ID token in OpenID Connect).
 */
interface TokenResponseValidator
{
    /**
     * @throws AuthwerkException
     */
    public function validateTokenResponse(JsonResponse $response, ?AuthorizationTransaction $transaction): void;
}
