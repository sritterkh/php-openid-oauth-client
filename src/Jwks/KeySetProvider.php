<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Jwks;

use Sritterkh\Jose\Jwk\JwkSet;
use Sritterkh\OAuth\Exception\OAuthException;

/**
 * Provides the public keys of a party, e.g. the "jwks_uri" of an authorization server.
 */
interface KeySetProvider
{
    /**
     * @throws OAuthException
     */
    public function keys(): JwkSet;

    /**
     * Fetches the keys again, e.g. after a signature with an unknown key ID (key rotation). Implementations may
     * rate-limit refreshes and return the current keys instead.
     *
     * @throws OAuthException
     */
    public function refresh(): JwkSet;
}
