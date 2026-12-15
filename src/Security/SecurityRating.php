<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Security;

/**
 * A qualitative security rating, derived from a score between 0 and 100.
 */
enum SecurityRating: string
{
    case Excellent = 'excellent';
    case Good = 'good';
    case Acceptable = 'acceptable';
    case Weak = 'weak';
    case Insecure = 'insecure';

    public static function fromScore(int $score): self
    {
        return match (true) {
            $score >= 90 => self::Excellent,
            $score >= 75 => self::Good,
            $score >= 55 => self::Acceptable,
            $score >= 30 => self::Weak,
            default => self::Insecure,
        };
    }

    /**
     * Whether the rating should be pointed out to administrators.
     */
    public function needsAttention(): bool
    {
        return \in_array($this, [self::Weak, self::Insecure], true);
    }
}
