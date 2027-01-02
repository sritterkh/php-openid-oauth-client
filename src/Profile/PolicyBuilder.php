<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

use BackedEnum;
use Sritterkh\OAuth\Exception\ProfileViolationException;

/**
 * Combines profiles and configured settings into an {@see EffectivePolicy}.
 *
 * @internal use {@see EffectivePolicy::create()}
 */
final class PolicyBuilder
{
    private const CONFIGURATION = 'configuration';

    /** @var array<string, list<string>> */
    private array $allowed = [];

    /** @var array<string, string> profile that last narrowed each list setting */
    private array $allowedBy = [];

    /** @var array<string, string> enforced flag => profile */
    private array $enforced = [];

    /** @var array<string, array{min: int|null, max: int|null}> */
    private array $bounds = [];

    /** @var array<string, array{value: list<string>|bool|int, profile: string}> */
    private array $defaults = [];

    /** @var array<string, string> */
    private array $requiredExtensions = [];

    /** @var array<string, string> */
    private array $forbiddenExtensions = [];

    /** @var list<array{profile: string, extensions: list<string>}> */
    private array $requireOneOf = [];

    /** @var list<array{profile: string, constraint: Constraint}> */
    private array $constraints = [];

    /** @var list<Violation> */
    private array $violations = [];

    private function __construct() {}

    /**
     * @param list<SecurityProfile>                           $profiles
     * @param array<string, list<string|BackedEnum>|bool|int> $configured
     *
     * @throws ProfileViolationException
     */
    public static function build(array $profiles, array $configured): EffectivePolicy
    {
        $builder = new self();
        $resolved = $builder->resolveProfiles($profiles);

        foreach ($resolved as $profile) {
            foreach ($profile->rules() as $rule) {
                $builder->apply($profile->name(), $rule);
            }
        }

        $builder->checkConsistency();
        $values = $builder->computeValues($configured);

        if ($builder->violations !== []) {
            throw new ProfileViolationException($builder->violations);
        }

        return new EffectivePolicy(
            \array_map(static fn(SecurityProfile $profile): string => $profile->name(), $resolved),
            $values,
            $builder->allowed,
            \array_map(static fn(): bool => true, $builder->enforced),
            $builder->bounds,
            $builder->requiredExtensions,
            $builder->forbiddenExtensions,
            $builder->requireOneOf,
            $builder->constraints,
        );
    }

    /**
     * Expands "extends" depth-first (parents before children), removes duplicates and adds the baseline profile
     * unless the legacy profile is used.
     *
     * @param list<SecurityProfile> $profiles
     *
     * @return list<SecurityProfile>
     */
    private function resolveProfiles(array $profiles): array
    {
        /** @var array<string, SecurityProfile> $resolved */
        $resolved = [];
        foreach ($profiles as $profile) {
            $this->visit($profile, [], $resolved);
        }

        if (!isset($resolved[LegacyProfile::NAME]) && !isset($resolved[BaselineProfile::NAME])) {
            $resolved = [BaselineProfile::NAME => new BaselineProfile()] + $resolved;
        }

        if (isset($resolved[LegacyProfile::NAME], $resolved[BaselineProfile::NAME])) {
            $this->violations[] = new Violation(LegacyProfile::NAME, 'The legacy profile cannot be combined with profiles based on the baseline profile.');
        }

        return array_values($resolved);
    }

    /**
     * @param list<string>                   $path     profile names on the way to this profile (cycle detection)
     * @param array<string, SecurityProfile> $resolved
     */
    private function visit(SecurityProfile $profile, array $path, array &$resolved): void
    {
        $name = $profile->name();
        if (\in_array($name, $path, true)) {
            $this->violations[] = new Violation($name, \sprintf('The profile extends itself (%s).', implode(' -> ', [...$path, $name])));

            return;
        }
        if (isset($resolved[$name])) {
            return;
        }
        foreach ($profile->extends() as $parent) {
            $this->visit($parent, [...$path, $name], $resolved);
        }
        $resolved[$name] = $profile;
    }

    private function apply(string $profile, Rule $rule): void
    {
        $setting = $rule->setting?->value;

        switch ($rule->type) {
            case RuleType::Allow:
                \assert($setting !== null && \is_array($rule->value));
                $current = $this->allowed[$setting] ?? Setting::from($setting)->universe();
                $this->allowed[$setting] = array_values(array_intersect($current, $rule->value));
                $this->allowedBy[$setting] = $profile;
                break;
            case RuleType::Enforce:
                \assert($setting !== null);
                $this->enforced[$setting] ??= $profile;
                break;
            case RuleType::Minimum:
            case RuleType::Maximum:
                \assert($setting !== null && \is_int($rule->value));
                $bounds = $this->bounds[$setting] ?? ['min' => null, 'max' => null];
                if ($rule->type === RuleType::Minimum) {
                    $bounds['min'] = max($bounds['min'] ?? $rule->value, $rule->value);
                } else {
                    $bounds['max'] = min($bounds['max'] ?? $rule->value, $rule->value);
                }
                $this->bounds[$setting] = $bounds;
                break;
            case RuleType::Default:
                \assert($setting !== null && $rule->value !== null);
                $this->defaults[$setting] ??= ['value' => $rule->value, 'profile' => $profile];
                break;
            case RuleType::RequireExtension:
                foreach ($rule->extensions as $extension) {
                    $this->requiredExtensions[$extension] ??= $profile;
                }
                break;
            case RuleType::ForbidExtension:
                foreach ($rule->extensions as $extension) {
                    $this->forbiddenExtensions[$extension] ??= $profile;
                }
                break;
            case RuleType::RequireOneOfExtensions:
                $this->requireOneOf[] = ['profile' => $profile, 'extensions' => $rule->extensions];
                break;
            case RuleType::Constraint:
                \assert($rule->constraint !== null);
                $this->constraints[] = ['profile' => $profile, 'constraint' => $rule->constraint];
                break;
        }
    }

    private function checkConsistency(): void
    {
        foreach ($this->allowed as $setting => $values) {
            if ($values === []) {
                $this->violations[] = new Violation($this->allowedBy[$setting] ?? '', 'The combined profiles allow no value at all.', $setting);
            }
        }

        foreach ($this->bounds as $setting => ['min' => $min, 'max' => $max]) {
            if ($min !== null && $max !== null && $min > $max) {
                $this->violations[] = new Violation('profiles', \sprintf('The combined profiles require a value between %d and %d.', $min, $max), $setting);
            }
        }

        foreach (array_intersect_key($this->requiredExtensions, $this->forbiddenExtensions) as $extension => $profile) {
            $this->violations[] = new Violation(
                $profile,
                \sprintf('The extension "%s" is required, but forbidden by the profile "%s".', $extension, $this->forbiddenExtensions[$extension] ?? ''),
            );
        }

        foreach ($this->requireOneOf as ['profile' => $profile, 'extensions' => $extensions]) {
            if (array_diff($extensions, array_keys($this->forbiddenExtensions)) === []) {
                $this->violations[] = new Violation($profile, \sprintf('All of the extensions "%s" are forbidden.', implode('", "', $extensions)));
            }
        }
    }

    /**
     * @param array<string, list<string|BackedEnum>|bool|int> $configured
     *
     * @return array<string, list<string>|bool|int>
     */
    private function computeValues(array $configured): array
    {
        $values = [];
        foreach (Setting::cases() as $setting) {
            $key = $setting->value;
            $hasConfigured = \array_key_exists($key, $configured);
            $source = $hasConfigured ? self::CONFIGURATION : ($this->defaults[$key]['profile'] ?? null);
            $value = $hasConfigured ? self::normalize($configured[$key]) : ($this->defaults[$key]['value'] ?? null);

            if ($value === null) {
                $values[$key] = $this->implicitValue($setting);
                continue;
            }

            $message = $this->check($setting, $value);
            if ($message !== null) {
                $this->violations[] = new Violation($source ?? self::CONFIGURATION, $message, $key);
                continue;
            }

            $values[$key] = $setting->kind() === SettingKind::Flag && isset($this->enforced[$key]) ? true : $value;
        }

        return $values;
    }

    /**
     * @return list<string>|bool|int
     */
    private function implicitValue(Setting $setting): array|bool|int
    {
        $key = $setting->value;

        return match ($setting->kind()) {
            SettingKind::List => $this->allowed[$key] ?? $setting->universe(),
            SettingKind::Flag => isset($this->enforced[$key]) || $setting->defaultValue() === true,
            SettingKind::Integer => max(
                $this->bounds[$key]['min'] ?? \PHP_INT_MIN,
                min($this->bounds[$key]['max'] ?? \PHP_INT_MAX, (int) $setting->defaultValue()),
            ),
        };
    }

    /**
     * @param list<string>|bool|int $value
     */
    private function check(Setting $setting, array|bool|int $value): ?string
    {
        $key = $setting->value;

        switch ($setting->kind()) {
            case SettingKind::List:
                if (!\is_array($value) || $value === []) {
                    return 'A non-empty list of values is required.';
                }
                $allowed = $this->allowed[$key] ?? $setting->universe();
                $invalid = array_diff($value, $allowed);

                return $invalid === [] ? null : \sprintf(
                    'The value(s) "%s" are not allowed by the active profiles (allowed: %s).',
                    implode('", "', $invalid),
                    implode(', ', $allowed),
                );
            case SettingKind::Flag:
                if (!\is_bool($value)) {
                    return 'A boolean value is required.';
                }

                return $value === false && isset($this->enforced[$key])
                    ? \sprintf('The setting must be enabled; it is enforced by the profile "%s".', $this->enforced[$key])
                    : null;
            case SettingKind::Integer:
                if (!\is_int($value)) {
                    return 'An integer value is required.';
                }
                $min = $this->bounds[$key]['min'] ?? null;
                $max = $this->bounds[$key]['max'] ?? null;
                if (($min !== null && $value < $min) || ($max !== null && $value > $max)) {
                    return \sprintf('The value %d is outside the range allowed by the active profiles (%s to %s).', $value, $min ?? '-∞', $max ?? '∞');
                }

                return null;
        }
    }

    /**
     * @param list<string|BackedEnum>|bool|int $value
     *
     * @return list<string>|bool|int
     */
    private static function normalize(array|bool|int $value): array|bool|int
    {
        if (!\is_array($value)) {
            return $value;
        }

        return array_values(array_unique(\array_map(
            static fn(string|BackedEnum $item): string => $item instanceof BackedEnum ? (string) $item->value : $item,
            $value,
        )));
    }
}
