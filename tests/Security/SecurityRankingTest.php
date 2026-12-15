<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Security;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\Jose\Algorithm\ContentEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\KeyEncryptionAlgorithm;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\Security\SecurityRanking;
use Sritterkh\OAuth\Security\SecurityRating;

#[CoversClass(SecurityRanking::class)]
#[CoversClass(SecurityRating::class)]
final class SecurityRankingTest extends TestCase
{
    #[Test]
    public function clientAuthenticationMethodsAreRankedByStrength(): void
    {
        $ranked = SecurityRanking::sortByStrength(ClientAuthenticationMethod::cases(), SecurityRanking::clientAuthenticationMethod(...));

        self::assertSame([
            ClientAuthenticationMethod::PrivateKeyJwt,
            ClientAuthenticationMethod::TlsClientAuth,
            ClientAuthenticationMethod::SelfSignedTlsClientAuth,
            ClientAuthenticationMethod::ClientSecretJwt,
            ClientAuthenticationMethod::ClientSecretBasic,
            ClientAuthenticationMethod::ClientSecretPost,
            ClientAuthenticationMethod::None,
        ], $ranked);
    }

    #[Test]
    public function signatureAlgorithmsPreferModernAsymmetricSchemes(): void
    {
        $ranked = SecurityRanking::sortByStrength([SignatureAlgorithm::HS256, SignatureAlgorithm::RS256, SignatureAlgorithm::PS256, SignatureAlgorithm::ES256, SignatureAlgorithm::EdDSA], SecurityRanking::signatureAlgorithm(...));

        self::assertSame([SignatureAlgorithm::EdDSA, SignatureAlgorithm::PS256, SignatureAlgorithm::ES256, SignatureAlgorithm::RS256, SignatureAlgorithm::HS256], $ranked, 'ties keep their order');
        foreach (SignatureAlgorithm::cases() as $algorithm) {
            self::assertGreaterThan(0, SecurityRanking::signatureAlgorithm($algorithm));
        }
    }

    #[Test]
    public function encryptionAlgorithmsAreRanked(): void
    {
        self::assertGreaterThan(SecurityRanking::keyEncryptionAlgorithm(KeyEncryptionAlgorithm::RsaOaep), SecurityRanking::keyEncryptionAlgorithm(KeyEncryptionAlgorithm::RsaOaep256));
        self::assertGreaterThan(SecurityRanking::keyEncryptionAlgorithm(KeyEncryptionAlgorithm::Direct), SecurityRanking::keyEncryptionAlgorithm(KeyEncryptionAlgorithm::EcdhEs));
        self::assertGreaterThan(SecurityRanking::contentEncryptionAlgorithm(ContentEncryptionAlgorithm::A128CbcHs256), SecurityRanking::contentEncryptionAlgorithm(ContentEncryptionAlgorithm::A256Gcm));
        foreach (KeyEncryptionAlgorithm::cases() as $algorithm) {
            self::assertGreaterThan(0, SecurityRanking::keyEncryptionAlgorithm($algorithm));
        }
        foreach (ContentEncryptionAlgorithm::cases() as $algorithm) {
            self::assertGreaterThan(0, SecurityRanking::contentEncryptionAlgorithm($algorithm));
        }
    }

    #[Test]
    public function pkceMethodsAreRanked(): void
    {
        self::assertSame(['S256', 'plain', 'unknown'], SecurityRanking::sortByStrength(['unknown', 'plain', 'S256'], SecurityRanking::pkceMethod(...)));
        self::assertSame(0, SecurityRanking::pkceMethod('unknown'));
    }

    #[Test]
    #[TestWith([100, SecurityRating::Excellent, false])]
    #[TestWith([90, SecurityRating::Excellent, false])]
    #[TestWith([89, SecurityRating::Good, false])]
    #[TestWith([75, SecurityRating::Good, false])]
    #[TestWith([74, SecurityRating::Acceptable, false])]
    #[TestWith([55, SecurityRating::Acceptable, false])]
    #[TestWith([54, SecurityRating::Weak, true])]
    #[TestWith([30, SecurityRating::Weak, true])]
    #[TestWith([29, SecurityRating::Insecure, true])]
    #[TestWith([0, SecurityRating::Insecure, true])]
    public function scoresMapToRatings(int $score, SecurityRating $rating, bool $needsAttention): void
    {
        self::assertSame($rating, SecurityRating::fromScore($score));
        self::assertSame($needsAttention, $rating->needsAttention());
    }
}
