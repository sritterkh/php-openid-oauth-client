<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Http;

use Psr\Http\Message\ResponseInterface;

/**
 * A successful response whose body is a JSON object.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class JsonResponse
{
    /**
     * @param array<string, mixed> $data
     */
    public function __construct(
        public readonly array $data,
        public readonly ResponseInterface $response,
    ) {}

    public function string(string $member): ?string
    {
        $value = $this->data[$member] ?? null;

        return \is_string($value) ? $value : null;
    }
}
