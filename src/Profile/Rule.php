<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

use BackedEnum;
use InvalidArgumentException;

/**
 * A declarative rule of a security profile. Create rules with the static factory methods.
 *
 * When profiles are combined, the strictest rule wins: allowed lists are intersected, enforced flags stay enforced,
 * the lowest maximum and the highest minimum apply, required and forbidden extensions are united.
 */
final class Rule
{
    /**
     * @param list<string>|bool|int|null $value
     * @param list<string>               $extensions
     */
    private function __construct(
        public readonly RuleType $type,
        public readonly ?Setting $setting = null,
        public readonly array|bool|int|null $value = null,
        public readonly array $extensions = [],
        public readonly ?Constraint $constraint = null,
    ) {}

    /**
     * Restricts a list setting to the given values.
     *
     * @param list<string|BackedEnum> $values
     */
    public static function allow(Setting $setting, array $values): self
    {
        self::assertKind($setting, SettingKind::List);

        return new self(RuleType::Allow, $setting, self::normalize($values));
    }

    /**
     * Requires a flag setting to be enabled.
     */
    public static function enforce(Setting $setting): self
    {
        self::assertKind($setting, SettingKind::Flag);

        return new self(RuleType::Enforce, $setting, true);
    }

    public static function minimum(Setting $setting, int $value): self
    {
        self::assertKind($setting, SettingKind::Integer);

        return new self(RuleType::Minimum, $setting, $value);
    }

    public static function maximum(Setting $setting, int $value): self
    {
        self::assertKind($setting, SettingKind::Integer);

        return new self(RuleType::Maximum, $setting, $value);
    }

    /**
     * Sets the value used when the configuration does not set one. Must itself satisfy all rules.
     *
     * @param list<string|BackedEnum>|bool|int $value
     */
    public static function default(Setting $setting, array|bool|int $value): self
    {
        $valid = match ($setting->kind()) {
            SettingKind::List => \is_array($value),
            SettingKind::Flag => \is_bool($value),
            SettingKind::Integer => \is_int($value),
        };
        if (!$valid) {
            throw new InvalidArgumentException(\sprintf('Invalid default value type for the setting "%s".', $setting->value));
        }

        return new self(RuleType::Default, $setting, \is_array($value) ? self::normalize($value) : $value);
    }

    public static function requireExtension(string $extensionKey): self
    {
        return new self(RuleType::RequireExtension, extensions: [$extensionKey]);
    }

    public static function forbidExtension(string $extensionKey): self
    {
        return new self(RuleType::ForbidExtension, extensions: [$extensionKey]);
    }

    /**
     * Requires at least one of the extensions, e.g. DPoP or mTLS for sender-constrained tokens.
     *
     * @param non-empty-list<string> $extensionKeys
     */
    public static function requireOneOfExtensions(array $extensionKeys): self
    {
        return new self(RuleType::RequireOneOfExtensions, extensions: $extensionKeys);
    }

    /**
     * A custom check of the configuration and the server metadata.
     */
    public static function constraint(Constraint $constraint): self
    {
        return new self(RuleType::Constraint, constraint: $constraint);
    }

    private static function assertKind(Setting $setting, SettingKind $kind): void
    {
        if ($setting->kind() !== $kind) {
            throw new InvalidArgumentException(\sprintf('The setting "%s" cannot be used with this rule.', $setting->value));
        }
    }

    /**
     * @param list<string|BackedEnum> $values
     *
     * @return list<string>
     */
    private static function normalize(array $values): array
    {
        return array_values(array_unique(\array_map(
            static fn(string|BackedEnum $value): string => $value instanceof BackedEnum ? (string) $value->value : $value,
            $values,
        )));
    }
}
