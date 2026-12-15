<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

/**
 * Relaxed rules for authorization servers that do not support current best practice (e.g. no PKCE, no TLS in
 * internal networks, HMAC-signed ID tokens). Replaces the baseline profile and must be chosen explicitly.
 *
 * Only use it if the server cannot be fixed, and document why.
 */
final class LegacyProfile implements SecurityProfile
{
    public const NAME = 'legacy';

    public function name(): string
    {
        return self::NAME;
    }

    public function extends(): array
    {
        return [];
    }

    public function rules(): iterable
    {
        yield Rule::default(Setting::PkceMethods, ['S256']);
        yield Rule::maximum(Setting::MaxClockSkew, 600);
        yield Rule::maximum(Setting::TransactionLifetime, 3600);
    }
}
