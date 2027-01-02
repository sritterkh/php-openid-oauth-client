<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Exception;

use Sritterkh\OAuth\Profile\Violation;

/**
 * The authorization server does not support what the configuration or the active security profiles require,
 * e.g. PKCE with S256 or a required endpoint.
 */
final class ProviderIncompatibleException extends AbstractOAuthException
{
    /**
     * @param non-empty-list<Violation> $violations
     */
    public function __construct(public readonly string $issuer, public readonly array $violations)
    {
        parent::__construct(
            \sprintf("The authorization server \"%s\" is incompatible with the configuration:\n- ", $issuer) . implode("\n- ", \array_map(
                static fn(Violation $violation): string => $violation->describe(),
                $violations,
            )),
            ErrorCode::ProviderIncompatible,
            ['issuer' => $issuer, 'violations' => \count($violations)],
        );
    }
}
