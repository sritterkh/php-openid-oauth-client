<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Pipeline;

use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Authwerk\OAuth\Http\FormRequest;

/**
 * Adds parameters or headers to token requests (e.g. the PKCE verifier).
 */
interface TokenRequestContributor
{
    /**
     * @param AuthorizationTransaction|null $transaction set for the authorization code grant
     */
    public function contributeToTokenRequest(FormRequest $request, ?AuthorizationTransaction $transaction): FormRequest;
}
