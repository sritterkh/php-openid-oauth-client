<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Jwks;

use Authwerk\Jose\Jwk\JwkSet;
use Authwerk\OAuth\Exception\AuthwerkException;

/**
 * Provides the public keys of a party, e.g. the "jwks_uri" of an authorization server.
 */
interface KeySetProvider
{
    /**
     * @throws AuthwerkException
     */
    public function keys(): JwkSet;

    /**
     * Fetches the keys again, e.g. after a signature with an unknown key ID (key rotation). Implementations may
     * rate-limit refreshes and return the current keys instead.
     *
     * @throws AuthwerkException
     */
    public function refresh(): JwkSet;
}
