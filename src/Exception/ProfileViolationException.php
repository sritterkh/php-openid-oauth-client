<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Exception;

use Authwerk\OAuth\Profile\Violation;

/**
 * The configuration violates one or more rules of the active security profiles, or the profiles contradict each
 * other. All violations are reported at once.
 */
final class ProfileViolationException extends AbstractAuthwerkException
{
    /**
     * @param non-empty-list<Violation> $violations
     */
    public function __construct(public readonly array $violations)
    {
        parent::__construct(
            "The configuration violates the active security profiles:\n- " . implode("\n- ", array_map(
                static fn(Violation $violation): string => $violation->describe(),
                $violations,
            )),
            ErrorCode::ProfileViolation,
            ['violations' => \count($violations)],
        );
    }
}
