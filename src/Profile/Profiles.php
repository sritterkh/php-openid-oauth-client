<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

/**
 * Factory for the built-in security profiles.
 */
final class Profiles
{
    private function __construct() {}

    public static function baseline(): SecurityProfile
    {
        return new BaselineProfile();
    }

    public static function oauth21(): SecurityProfile
    {
        return new OAuth21Profile();
    }

    public static function fapi2Security(): SecurityProfile
    {
        return new Fapi2SecurityProfile();
    }

    public static function legacy(): SecurityProfile
    {
        return new LegacyProfile();
    }
}
