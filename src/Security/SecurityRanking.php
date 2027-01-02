<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security;

use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;

/**
 * The single source of truth for how strong each protocol option is (0 to 100).
 *
 * The negotiator uses it to choose the strongest option both sides support; the scorer uses it to rate
 * configurations; integrations use it to annotate options in configuration forms. The scale reflects current
 * guidance (RFC 9700, FAPI 2.0, NIST SP 800-57/131A).
 */
final class SecurityRanking
{
    private function __construct() {}

    public static function clientAuthenticationMethod(ClientAuthenticationMethod $method): int
    {
        return match ($method) {
            // Asymmetric proof of possession, no shared secret.
            ClientAuthenticationMethod::PrivateKeyJwt, ClientAuthenticationMethod::TlsClientAuth => 100,
            ClientAuthenticationMethod::SelfSignedTlsClientAuth => 95,
            // Shared secret that never travels over the wire, replay-limited assertion.
            ClientAuthenticationMethod::ClientSecretJwt => 70,
            // Shared secret sent with every request.
            ClientAuthenticationMethod::ClientSecretBasic => 55,
            ClientAuthenticationMethod::ClientSecretPost => 50,
            // Public client: acceptable only with PKCE.
            ClientAuthenticationMethod::None => 40,
        };
    }

    public static function signatureAlgorithm(SignatureAlgorithm $algorithm): int
    {
        return match ($algorithm) {
            SignatureAlgorithm::EdDSA, SignatureAlgorithm::Ed25519 => 100,
            SignatureAlgorithm::ES256, SignatureAlgorithm::ES384, SignatureAlgorithm::ES512 => 95,
            SignatureAlgorithm::PS256, SignatureAlgorithm::PS384, SignatureAlgorithm::PS512 => 95,
            // PKCS#1 v1.5 padding: still secure for signatures, but superseded and excluded by FAPI 2.0.
            SignatureAlgorithm::RS256, SignatureAlgorithm::RS384, SignatureAlgorithm::RS512 => 70,
            // Symmetric: everyone holding the secret can forge tokens. Longer hashes win if the secret allows them.
            SignatureAlgorithm::HS512 => 39,
            SignatureAlgorithm::HS384 => 37,
            SignatureAlgorithm::HS256 => 35,
        };
    }

    public static function keyEncryptionAlgorithm(KeyEncryptionAlgorithm $algorithm): int
    {
        return match ($algorithm) {
            KeyEncryptionAlgorithm::EcdhEs, KeyEncryptionAlgorithm::EcdhEsA128Kw, KeyEncryptionAlgorithm::EcdhEsA192Kw, KeyEncryptionAlgorithm::EcdhEsA256Kw => 100,
            KeyEncryptionAlgorithm::RsaOaep256 => 90,
            // RSA-OAEP with SHA-1.
            KeyEncryptionAlgorithm::RsaOaep => 70,
            KeyEncryptionAlgorithm::A256Kw, KeyEncryptionAlgorithm::A256GcmKw, KeyEncryptionAlgorithm::A192Kw, KeyEncryptionAlgorithm::A192GcmKw,
            KeyEncryptionAlgorithm::A128Kw, KeyEncryptionAlgorithm::A128GcmKw, KeyEncryptionAlgorithm::Direct => 65,
        };
    }

    public static function contentEncryptionAlgorithm(ContentEncryptionAlgorithm $algorithm): int
    {
        return match ($algorithm) {
            ContentEncryptionAlgorithm::A256Gcm => 100,
            ContentEncryptionAlgorithm::A192Gcm, ContentEncryptionAlgorithm::A128Gcm, ContentEncryptionAlgorithm::A256CbcHs512 => 95,
            ContentEncryptionAlgorithm::A192CbcHs384, ContentEncryptionAlgorithm::A128CbcHs256 => 90,
        };
    }

    public static function pkceMethod(string $method): int
    {
        return match ($method) {
            'S256' => 100,
            'plain' => 30,
            default => 0,
        };
    }

    /**
     * Sorts options by descending strength; ties keep their original order.
     *
     * @template T
     *
     * @param list<T>          $options
     * @param callable(T): int $rank
     *
     * @return list<T>
     */
    public static function sortByStrength(array $options, callable $rank): array
    {
        $indexed = [];
        foreach ($options as $index => $option) {
            $indexed[] = [$rank($option), $index, $option];
        }
        usort($indexed, static fn(array $a, array $b): int => [$b[0], $a[1]] <=> [$a[0], $b[1]]);

        return \array_map(static fn(array $entry): mixed => $entry[2], $indexed);
    }
}
