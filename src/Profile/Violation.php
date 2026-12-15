<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Profile;

/**
 * A single rule violation found while checking a configuration or server metadata against a security profile.
 */
final class Violation
{
    public function __construct(
        public readonly string $source,
        public readonly string $message,
        public readonly ?string $setting = null,
    ) {}

    public function describe(): string
    {
        return \sprintf('[%s] %s%s', $this->source, $this->setting === null ? '' : $this->setting . ': ', $this->message);
    }
}
