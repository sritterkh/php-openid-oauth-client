<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\Profile\Setting;

/**
 * Ratings of individual options, e.g. to annotate select boxes and inputs in configuration forms.
 */
final class OptionRatings
{
    private function __construct() {}

    /**
     * @return array<string, array{score: int, rating: SecurityRating}> keyed by method, strongest first
     */
    public static function clientAuthenticationMethods(): array
    {
        return self::rate(
            SecurityRanking::sortByStrength(ClientAuthenticationMethod::cases(), SecurityRanking::clientAuthenticationMethod(...)),
            static fn(ClientAuthenticationMethod $method): array => [$method->value, SecurityRanking::clientAuthenticationMethod($method)],
        );
    }

    /**
     * @return array<string, array{score: int, rating: SecurityRating}> keyed by algorithm, strongest first
     */
    public static function signatureAlgorithms(): array
    {
        return self::rate(
            SecurityRanking::sortByStrength(SignatureAlgorithm::cases(), SecurityRanking::signatureAlgorithm(...)),
            static fn(SignatureAlgorithm $algorithm): array => [$algorithm->value, SecurityRanking::signatureAlgorithm($algorithm)],
        );
    }

    /**
     * @return array<string, array{score: int, rating: SecurityRating}>
     */
    public static function pkceMethods(): array
    {
        return self::rate(['S256', 'plain'], static fn(string $method): array => [$method, SecurityRanking::pkceMethod($method)]);
    }

    /**
     * @return array<string, array{score: int, rating: SecurityRating}> built-in profiles
     */
    public static function profiles(): array
    {
        return self::rate(['fapi2-security', 'oauth21', 'baseline', 'legacy'], static fn(string $profile): array => [$profile, match ($profile) {
            'fapi2-security' => 100,
            'oauth21' => 95,
            'baseline' => 90,
            default => 35,
        }]);
    }

    /**
     * Rates a single value of a setting.
     *
     * @param list<string>|bool|int $value
     */
    public static function setting(Setting $setting, array|bool|int $value): SecurityRating
    {
        return SecurityRating::fromScore(match ($setting) {
            Setting::RequireHttps => $value === true ? 100 : 0,
            Setting::RequirePkce => $value === true ? 100 : 40,
            Setting::RequireIssuerParameter => $value === true ? 100 : 80,
            Setting::PushedAuthorizationRequests => $value === true ? 100 : 75,
            Setting::RequirePushedAuthorizationRequests => $value === true ? 100 : 85,
            Setting::MaxClockSkew => \is_int($value) ? match (true) {
                $value <= 30 => 100,
                $value <= 60 => 85,
                $value <= 120 => 65,
                default => 40,
            } : 0,
            Setting::TransactionLifetime => \is_int($value) ? match (true) {
                $value <= 600 => 90,
                $value <= 1800 => 70,
                default => 45,
            } : 0,
            Setting::PkceMethods => \is_array($value) ? self::weakest($value, SecurityRanking::pkceMethod(...)) : 0,
            Setting::TokenSigningAlgorithms, Setting::ClientAssertionSigningAlgorithms, Setting::RequestObjectSigningAlgorithms, Setting::DpopSigningAlgorithms => \is_array($value)
                ? self::weakest($value, static fn(string $name): int => ($algorithm = SignatureAlgorithm::tryFrom($name)) === null ? 0 : SecurityRanking::signatureAlgorithm($algorithm))
                : 0,
            Setting::ClientAuthenticationMethods => \is_array($value)
                ? self::weakest($value, static fn(string $name): int => ($method = ClientAuthenticationMethod::tryFrom($name)) === null ? 0 : SecurityRanking::clientAuthenticationMethod($method))
                : 0,
        });
    }

    /**
     * @param list<string>             $values
     * @param callable(string): int    $rank
     */
    private static function weakest(array $values, callable $rank): int
    {
        return $values === [] ? 0 : min(\array_map($rank, $values));
    }

    /**
     * @template T
     *
     * @param list<T>                              $options
     * @param callable(T): array{0: string, 1: int} $describe
     *
     * @return array<string, array{score: int, rating: SecurityRating}>
     */
    private static function rate(array $options, callable $describe): array
    {
        $ratings = [];
        foreach ($options as $option) {
            [$key, $score] = $describe($option);
            $ratings[$key] = ['score' => $score, 'rating' => SecurityRating::fromScore($score)];
        }

        return $ratings;
    }
}
