<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Profile;

use Sritterkh\OAuth\Profile\SecurityProfile;

final class CyclicProfile implements SecurityProfile
{
    public function name(): string
    {
        return 'cyclic';
    }

    public function extends(): array
    {
        return [$this];
    }

    public function rules(): iterable
    {
        return [];
    }
}
