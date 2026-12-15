<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

enum RuleType
{
    case Allow;
    case Enforce;
    case Minimum;
    case Maximum;
    case Default;
    case RequireExtension;
    case ForbidExtension;
    case RequireOneOfExtensions;
    case Constraint;
}
