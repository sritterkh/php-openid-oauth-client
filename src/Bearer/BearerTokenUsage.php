<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Bearer;

use InvalidArgumentException;
use Psr\Http\Message\RequestInterface;
use Sritterkh\OAuth\Token\TokenSet;

/**
 * Sends bearer tokens to resource servers (RFC 6750).
 *
 * Only the Authorization header is used (section 2.1). Form and query transmission are not offered: they leak
 * tokens into logs and caches and are discouraged by RFC 9700.
 */
final class BearerTokenUsage
{
    /**
     * @throws InvalidArgumentException if the token is not a bearer token or contains invalid characters
     */
    public function authorize(RequestInterface $request, TokenSet|string $token): RequestInterface
    {
        if ($token instanceof TokenSet) {
            if (!$token->isBearer()) {
                // RFC 6749, section 7.1: a client must not use a token whose type it does not understand.
                throw new InvalidArgumentException(\sprintf('The access token is of type "%s", not "Bearer".', $token->tokenType));
            }
            $token = $token->accessToken;
        }

        if (preg_match('/^[A-Za-z0-9\-._~+\/]+=*$/D', $token) !== 1) {
            throw new InvalidArgumentException('The access token contains characters not allowed in a bearer token (RFC 6750, section 2.1).');
        }

        return $request->withHeader('Authorization', 'Bearer ' . $token);
    }
}
