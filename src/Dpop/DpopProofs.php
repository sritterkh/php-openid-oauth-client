<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Dpop;

use JsonException;
use Psr\Http\Message\ResponseInterface;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Serialization\Base64Url;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Http\Environment;

/**
 * Creates DPoP proofs (RFC 9449, section 4.2) and remembers the nonces servers hand out (section 8), per origin.
 *
 * @internal used by the DPoP extension and the resource client
 */
final class DpopProofs
{
    public const TYPE = 'dpop+jwt';
    public const HEADER = 'DPoP';
    public const NONCE_HEADER = 'DPoP-Nonce';
    private const NONCE_TTL = 3600;

    public function __construct(private readonly Environment $environment) {}

    /**
     * @param string      $method      the HTTP method of the request
     * @param string      $uri         the target URI; query and fragment are removed (section 4.2)
     * @param string|null $accessToken the access token the request carries ("ath", section 7.1)
     *
     * @throws ConfigurationException if the key cannot sign
     */
    public function create(Jwk $key, string $method, string $uri, ?string $accessToken = null): string
    {
        $algorithm = self::algorithm($key);
        $claims = [
            'jti' => Base64Url::encode(random_bytes(24)),
            'htm' => strtoupper($method),
            'htu' => self::targetUri($uri),
            'iat' => $this->environment->clock->now()->getTimestamp(),
        ];
        $nonce = $this->nonce($uri);
        if ($nonce !== null) {
            $claims['nonce'] = $nonce;
        }
        if ($accessToken !== null) {
            $claims['ath'] = Base64Url::encode(hash('sha256', $accessToken, true));
        }

        try {
            // The key travels in the "jwk" header; a "kid" would only make verifiers look for it elsewhere.
            $signingKey = Jwk::fromArray(array_diff_key($key->toArray(), ['kid' => true]));

            return $this->environment->jose->signer()->sign(
                json_encode($claims, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES),
                $signingKey,
                $algorithm,
                ['typ' => self::TYPE, 'jwk' => self::publicMembers($key)],
            );
        } catch (JoseException|JsonException $e) {
            throw new ConfigurationException('The DPoP proof could not be signed: ' . $e->getMessage(), ErrorCode::ConfigurationInvalid, [], $e);
        }
    }

    /**
     * Remembers a nonce from a response, if it contains one. Returns whether it did.
     */
    public function rememberNonce(string $uri, ResponseInterface $response): bool
    {
        $nonce = $response->getHeaderLine(self::NONCE_HEADER);
        // Section 8.1: the nonce uses the NQCHAR syntax.
        if ($nonce === '' || preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+$/D', $nonce) !== 1) {
            return false;
        }
        $this->environment->cache->set(self::nonceKey($uri), $nonce, self::NONCE_TTL);

        return true;
    }

    /**
     * The algorithm a key signs proofs with; generated keys carry it in "alg".
     */
    public static function algorithm(Jwk $key): SignatureAlgorithm
    {
        $algorithm = SignatureAlgorithm::tryFrom((string) $key->algorithm());
        if ($algorithm !== null && !$algorithm->isSymmetric()) {
            return $algorithm;
        }

        return match ($key->curve()) {
            'P-256' => SignatureAlgorithm::ES256,
            'P-384' => SignatureAlgorithm::ES384,
            'P-521' => SignatureAlgorithm::ES512,
            'Ed25519' => SignatureAlgorithm::EdDSA,
            default => SignatureAlgorithm::PS256,
        };
    }

    /**
     * Section 4.2: "htu" without query and fragment.
     */
    public static function targetUri(string $uri): string
    {
        return explode('#', explode('?', $uri, 2)[0], 2)[0];
    }

    private function nonce(string $uri): ?string
    {
        $nonce = $this->environment->cache->get(self::nonceKey($uri));

        return \is_string($nonce) ? $nonce : null;
    }

    private static function nonceKey(string $uri): string
    {
        $parts = parse_url($uri);
        $origin = ($parts['scheme'] ?? '') . '://' . ($parts['host'] ?? '') . (isset($parts['port']) ? ':' . $parts['port'] : '');

        return 'oauth.dpop_nonce.' . hash('sha256', strtolower($origin));
    }

    /**
     * The public key members only: the "jwk" header must not contain private material (section 4.2).
     *
     * @return array<string, mixed>
     */
    private static function publicMembers(Jwk $key): array
    {
        return array_intersect_key($key->toPublic()->toArray(), array_flip(['kty', 'crv', 'x', 'y', 'n', 'e']));
    }
}
