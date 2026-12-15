<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Pipeline;

use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Http\FormRequest;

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
