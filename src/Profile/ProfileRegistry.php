<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

use Sritterkh\OAuth\Exception\ConfigurationException;

/**
 * Resolves profile names used in array configurations. Contains the built-in profiles; register your own.
 */
final class ProfileRegistry
{
    /** @var array<string, SecurityProfile> */
    private array $profiles = [];

    public function __construct(SecurityProfile ...$additionalProfiles)
    {
        foreach ([new BaselineProfile(), new OAuth21Profile(), new Fapi2SecurityProfile(), new LegacyProfile(), ...$additionalProfiles] as $profile) {
            $this->profiles[$profile->name()] = $profile;
        }
    }

    public function register(SecurityProfile $profile): void
    {
        $this->profiles[$profile->name()] = $profile;
    }

    /**
     * @throws ConfigurationException
     */
    public function get(string $name): SecurityProfile
    {
        return $this->profiles[$name] ?? throw ConfigurationException::invalid(
            \sprintf('The security profile "%s" is unknown. Known profiles: %s.', $name, implode(', ', array_keys($this->profiles))),
        );
    }

    /**
     * @return list<string>
     */
    public function names(): array
    {
        return array_keys($this->profiles);
    }
}
