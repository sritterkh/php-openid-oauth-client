<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Fixtures;

use Sritterkh\OAuth\Profile\Rule;
use Sritterkh\OAuth\Profile\SecurityProfile;

/**
 * A configurable profile for tests.
 */
final class TestProfile implements SecurityProfile
{
    /**
     * @param list<Rule>            $rules
     * @param list<SecurityProfile> $extends
     */
    public function __construct(
        private readonly string $name = 'test',
        private readonly array $rules = [],
        private readonly array $extends = [],
    ) {}

    public function name(): string
    {
        return $this->name;
    }

    public function extends(): array
    {
        return $this->extends;
    }

    public function rules(): iterable
    {
        return $this->rules;
    }
}
