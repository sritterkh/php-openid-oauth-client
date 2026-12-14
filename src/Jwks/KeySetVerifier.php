<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Jwks;

use Authwerk\Jose\Algorithm\SignatureAlgorithm;
use Authwerk\Jose\Exception\JoseException;
use Authwerk\Jose\Exception\KeyNotFoundException;
use Authwerk\Jose\Jws\JwsVerifier;
use Authwerk\Jose\Jws\VerifiedJws;

/**
 * Verifies a JWS with the keys of a provider and refreshes them once if the signing key is unknown (key rotation).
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
