<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Jwks;

use Sritterkh\Jose\Jwk\JwkSet;

final class StaticKeySetProvider implements KeySetProvider
{
    public function __construct(private readonly JwkSet $keys) {}

    public function keys(): JwkSet
    {
        return $this->keys;
    }

    public function refresh(): JwkSet
    {
        return $this->keys;
    }
}
