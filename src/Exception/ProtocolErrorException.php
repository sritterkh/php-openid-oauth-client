<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Exception;

use Psr\Http\Message\ResponseInterface;

/**
 * The authorization server answered with an OAuth error response (RFC 6749, sections 4.1.2.1 and 5.2).
 *
 * Use {@see fromErrorResponse()} to obtain the most specific subclass for an error code.
 */
abstract class ProtocolErrorException extends AbstractOAuthException
{
    private ?ResponseInterface $response = null;

    final public function __construct(
        public readonly string $error,
        public readonly ?string $errorDescription,
        public readonly ?string $errorUri,
        ErrorCode $errorCode,
        string $endpoint,
    ) {
        parent::__construct(
            \sprintf('The %s returned the error "%s"%s.', $endpoint, $error, $errorDescription === null ? '' : ': ' . $errorDescription),
            $errorCode,
            ['oauth_error' => $error, 'oauth_error_description' => $errorDescription, 'oauth_error_uri' => $errorUri, 'endpoint' => $endpoint],
        );
    }

    /**
     * Creates the exception for an error response.
     *
     * @param array<string, mixed> $parameters the parameters of the error response
     * @param string               $endpoint   human-readable name of the responding endpoint, e.g. "token endpoint"
     */
    public static function fromErrorResponse(array $parameters, string $endpoint): self
    {
        $error = \is_string($parameters['error'] ?? null) && $parameters['error'] !== '' ? $parameters['error'] : 'invalid_response';
        $description = \is_string($parameters['error_description'] ?? null) ? self::sanitize($parameters['error_description']) : null;
        $uri = \is_string($parameters['error_uri'] ?? null) ? self::sanitize($parameters['error_uri']) : null;

        return match ($error) {
            'access_denied' => new AccessDeniedException($error, $description, $uri, ErrorCode::AccessDenied, $endpoint),
            'interaction_required', 'login_required', 'consent_required', 'account_selection_required'
                => new InteractionRequiredException($error, $description, $uri, ErrorCode::InteractionRequired, $endpoint),
            'invalid_grant' => new InvalidGrantException($error, $description, $uri, ErrorCode::InvalidGrant, $endpoint),
            'invalid_client', 'unauthorized_client' => new InvalidClientException($error, $description, $uri, ErrorCode::InvalidClient, $endpoint),
            default => new OAuthErrorException($error, $description, $uri, ErrorCode::ProtocolError, $endpoint),
        };
    }

    /**
     * The HTTP response with the error, if it came from a direct request (e.g. for its DPoP-Nonce header).
     */
    public function response(): ?ResponseInterface
    {
        return $this->response;
    }

    /**
     * @internal set by the transport before the exception is thrown
     */
    public function withResponse(ResponseInterface $response): static
    {
        $this->response = $response;

        return $this;
    }

    /**
     * Error descriptions come from a remote party: limit their length and strip control characters before they
     * end up in logs.
     */
    private static function sanitize(string $value): string
    {
        return mb_substr((string) preg_replace('/[\x00-\x1F\x7F]/u', '', $value), 0, 500);
    }
}
