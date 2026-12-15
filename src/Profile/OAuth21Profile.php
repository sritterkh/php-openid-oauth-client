<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

use Sritterkh\OAuth\Profile\Constraint\ServerMustAdvertisePkce;

/**
 * OAuth 2.1 (draft-ietf-oauth-v2-1). For clients, OAuth 2.1 largely codifies the baseline; in addition, the
 * authorization server must advertise PKCE support with S256 in its metadata.
 */
final class OAuth21Profile implements SecurityProfile
{
    public const NAME = 'oauth21';

    public function name(): string
    {
        return self::NAME;
    }

    public function extends(): array
    {
        return [new BaselineProfile()];
    }

    public function rules(): iterable
    {
        yield Rule::constraint(new ServerMustAdvertisePkce());
    }
}
