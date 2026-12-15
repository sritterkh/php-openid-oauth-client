<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

/**
 * A named set of rules restricting what a client may be configured to do, e.g. "oauth21" or "fapi2-security".
 *
 * Implement this interface to define your own profiles, typically by extending a built-in profile:
 *
 *     public function extends(): array { return [Profiles::oauth21()]; }
 */
interface SecurityProfile
{
    /**
     * Unique name, used in array configurations and error messages.
     */
    public function name(): string;

    /**
     * Profiles whose rules apply as well.
     *
     * @return list<SecurityProfile>
     */
    public function extends(): array;

    /**
     * @return iterable<Rule>
     */
    public function rules(): iterable;
}
