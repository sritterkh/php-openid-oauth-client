<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

enum SettingKind
{
    /** A list of allowed values; profiles narrow it, the configuration picks a subset. */
    case List;

    /** A security switch; profiles can enforce it, the configuration can enable it. */
    case Flag;

    /** A number; profiles set lower and upper bounds. */
    case Integer;
}
