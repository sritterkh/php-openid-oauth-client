<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Jwks;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Exception\KeyNotFoundException;
use Sritterkh\Jose\Jws\JwsVerifier;
use Sritterkh\Jose\Jws\VerifiedJws;

/**
 * Verifies a JWS with the keys of a provider and refreshes them once if the signing key is unknown (key rotation).
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class KeySetVerifier
{
    public function __construct(
        private readonly JwsVerifier $verifier,
        private readonly KeySetProvider $keys,
    ) {}

    /**
     * @param list<SignatureAlgorithm> $allowedAlgorithms
     *
     * @throws JoseException
     */
    public function verify(string $token, array $allowedAlgorithms): VerifiedJws
    {
        try {
            return $this->verifier->verify($token, $this->keys->keys(), $allowedAlgorithms);
        } catch (KeyNotFoundException) {
            return $this->verifier->verify($token, $this->keys->refresh(), $allowedAlgorithms);
        }
    }
}
