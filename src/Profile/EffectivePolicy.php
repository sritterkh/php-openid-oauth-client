<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

use BackedEnum;
use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\Exception\ProfileViolationException;

/**
 * The result of combining all active security profiles with the configured settings.
 *
 * Every component consults this object at runtime, so a profile restriction applies everywhere at once.
 */
final class EffectivePolicy
{
    /**
     * @param list<string>                                      $profiles          names of all active profiles
     * @param array<string, list<string>|bool|int>              $values            effective value per setting
     * @param array<string, list<string>>                       $allowed           allowed values per list setting
     * @param array<string, bool>                               $enforced          enforced flags
     * @param array<string, array{min: int|null, max: int|null}> $bounds            bounds per integer setting
     * @param array<string, string>                             $requiredExtensions extension key => profile
     * @param array<string, string>                             $forbiddenExtensions extension key => profile
     * @param list<array{profile: string, extensions: list<string>}> $requireOneOf
     * @param list<array{profile: string, constraint: Constraint}>   $constraints
     */
    public function __construct(
        public readonly array $profiles,
        private readonly array $values,
        private readonly array $allowed,
        private readonly array $enforced,
        private readonly array $bounds,
        private readonly array $requiredExtensions,
        private readonly array $forbiddenExtensions,
        private readonly array $requireOneOf,
        private readonly array $constraints,
    ) {}

    /**
     * Combines profiles and configured settings.
     *
     * @param list<SecurityProfile>                              $profiles   the baseline profile is added unless "legacy" is among them
     * @param array<string, list<string|BackedEnum>|bool|int>   $configured configured values keyed by {@see Setting} value
     *
     * @throws ProfileViolationException
     */
    public static function create(array $profiles, array $configured = []): self
    {
        return PolicyBuilder::build($profiles, $configured);
    }

    /**
     * @return list<string>
     */
    public function list(Setting $setting): array
    {
        $value = $this->values[$setting->value] ?? $setting->defaultValue();

        return \is_array($value) ? $value : [];
    }

    public function flag(Setting $setting): bool
    {
        return ($this->values[$setting->value] ?? $setting->defaultValue()) === true;
    }

    public function integer(Setting $setting): int
    {
        $value = $this->values[$setting->value] ?? $setting->defaultValue();

        return \is_int($value) ? $value : 0;
    }

    /**
     * @return list<SignatureAlgorithm>
     */
    public function tokenSigningAlgorithms(): array
    {
        return self::signatureAlgorithms($this->list(Setting::TokenSigningAlgorithms));
    }

    /**
     * @return list<SignatureAlgorithm>
     */
    public function clientAssertionSigningAlgorithms(): array
    {
        return self::signatureAlgorithms($this->list(Setting::ClientAssertionSigningAlgorithms));
    }

    /**
     * @return list<SignatureAlgorithm>
     */
    public function requestObjectSigningAlgorithms(): array
    {
        return self::signatureAlgorithms($this->list(Setting::RequestObjectSigningAlgorithms));
    }

    /**
     * @return list<SignatureAlgorithm> in order of preference
     */
    public function dpopSigningAlgorithms(): array
    {
        return self::signatureAlgorithms($this->list(Setting::DpopSigningAlgorithms));
    }

    public function allowsClientAuthenticationMethod(ClientAuthenticationMethod $method): bool
    {
        return \in_array($method->value, $this->list(Setting::ClientAuthenticationMethods), true);
    }

    /**
     * @return list<string>
     */
    public function pkceMethods(): array
    {
        return $this->list(Setting::PkceMethods);
    }

    public function requirePkce(): bool
    {
        return $this->flag(Setting::RequirePkce);
    }

    public function requireHttps(): bool
    {
        return $this->flag(Setting::RequireHttps);
    }

    public function requireIssuerParameter(): bool
    {
        return $this->flag(Setting::RequireIssuerParameter);
    }

    public function usePushedAuthorizationRequests(): bool
    {
        return $this->flag(Setting::PushedAuthorizationRequests);
    }

    public function requirePushedAuthorizationRequests(): bool
    {
        return $this->flag(Setting::RequirePushedAuthorizationRequests);
    }

    public function maxClockSkew(): int
    {
        return $this->integer(Setting::MaxClockSkew);
    }

    public function transactionLifetime(): int
    {
        return $this->integer(Setting::TransactionLifetime);
    }

    /**
     * Checks which of the enabled extensions violate the extension rules of the profiles.
     *
     * @param list<string> $enabledExtensions
     *
     * @return list<Violation>
     */
    public function checkExtensions(array $enabledExtensions): array
    {
        $violations = [];
        foreach ($this->requiredExtensions as $extension => $profile) {
            if (!\in_array($extension, $enabledExtensions, true)) {
                $violations[] = new Violation($profile, \sprintf('The extension "%s" is required.', $extension));
            }
        }
        foreach ($this->forbiddenExtensions as $extension => $profile) {
            if (\in_array($extension, $enabledExtensions, true)) {
                $violations[] = new Violation($profile, \sprintf('The extension "%s" is not allowed.', $extension));
            }
        }
        foreach ($this->requireOneOf as ['profile' => $profile, 'extensions' => $extensions]) {
            if (array_intersect($extensions, $enabledExtensions) === []) {
                $violations[] = new Violation($profile, \sprintf('One of the extensions "%s" is required.', implode('", "', $extensions)));
            }
        }

        return $violations;
    }

    /**
     * @return list<array{profile: string, constraint: Constraint}>
     */
    public function constraints(): array
    {
        return $this->constraints;
    }

    /**
     * A machine-readable description of the policy, e.g. for admin interfaces that disable options a profile forbids.
     *
     * @return array{
     *     profiles: list<string>,
     *     settings: array<string, array{value: list<string>|bool|int, allowed?: list<string>, enforced?: bool, min?: int|null, max?: int|null}>,
     *     required_extensions: list<string>,
     *     forbidden_extensions: list<string>,
     *     require_one_of_extensions: list<list<string>>
     * }
     */
    public function describe(): array
    {
        $settings = [];
        foreach (Setting::cases() as $setting) {
            $description = ['value' => $this->values[$setting->value] ?? $setting->defaultValue()];
            $description += match ($setting->kind()) {
                SettingKind::List => ['allowed' => $this->allowed[$setting->value] ?? $setting->universe()],
                SettingKind::Flag => ['enforced' => $this->enforced[$setting->value] ?? false],
                SettingKind::Integer => $this->bounds[$setting->value] ?? ['min' => null, 'max' => null],
            };
            $settings[$setting->value] = $description;
        }

        return [
            'profiles' => $this->profiles,
            'settings' => $settings,
            'required_extensions' => array_keys($this->requiredExtensions),
            'forbidden_extensions' => array_keys($this->forbiddenExtensions),
            'require_one_of_extensions' => \array_map(static fn(array $group): array => $group['extensions'], $this->requireOneOf),
        ];
    }

    /**
     * @param list<string> $names
     *
     * @return list<SignatureAlgorithm>
     */
    private static function signatureAlgorithms(array $names): array
    {
        return array_values(array_filter(\array_map(SignatureAlgorithm::tryFrom(...), $names)));
    }
}
