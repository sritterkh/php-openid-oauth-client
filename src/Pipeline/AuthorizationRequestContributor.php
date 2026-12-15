<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Pipeline;

/**
 * Adds parameters to authorization requests (e.g. PKCE, RAR, prompt).
 */
interface AuthorizationRequestContributor
{
    public function contributeToAuthorizationRequest(AuthorizationRequestBuilder $request): void;
}
