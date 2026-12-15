<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security;

/**
 * A check contributing findings to a security assessment. Implement it to add checks, e.g. for extensions.
 */
interface SecurityCheck
{
    /**
     * @return iterable<Finding>
     */
    public function assess(AssessmentSubject $subject): iterable;
}
