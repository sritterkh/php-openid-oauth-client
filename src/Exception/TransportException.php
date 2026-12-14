<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Exception;

use Throwable;

/**
 * The authorization server could not be reached or answered with something that is neither a success nor an OAuth
 * error response.
 */
final class TransportException extends AbstractAuthwerkException
{
    public static function requestFailed(string $endpoint, Throwable $previous): self
    {
        return new self(\sprintf('The request to the %s failed: %s', $endpoint, $previous->getMessage()), ErrorCode::TransportFailure, ['endpoint' => $endpoint], $previous);
    }

    public static function unexpectedResponse(string $endpoint, int $status, string $reason): self
    {
        return new self(
            \sprintf('The %s returned an unexpected response (HTTP %d): %s', $endpoint, $status, $reason),
            ErrorCode::UnexpectedResponse,
            ['endpoint' => $endpoint, 'http_status' => $status],
        );
    }
}
