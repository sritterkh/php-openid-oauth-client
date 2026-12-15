<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\DeviceAuthorization;

use Sritterkh\OAuth\Token\TokenSet;

/**
 * The outcome of one poll: still pending (poll again after {@see $authorization}'s interval) or completed.
 */
final class DevicePollResult
{
    private function __construct(
        public readonly ?TokenSet $tokens,
        public readonly DeviceAuthorization $authorization,
    ) {}

    public static function pending(DeviceAuthorization $authorization): self
    {
        return new self(null, $authorization);
    }

    public static function completed(TokenSet $tokens, DeviceAuthorization $authorization): self
    {
        return new self($tokens, $authorization);
    }

    public function isCompleted(): bool
    {
        return $this->tokens !== null;
    }
}
