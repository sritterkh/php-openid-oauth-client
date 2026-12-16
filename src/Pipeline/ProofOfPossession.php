<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Pipeline;

use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Exception\ProtocolErrorException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Http\JsonResponse;
use Sritterkh\OAuth\Token\TokenSet;

/**
 * Binds tokens to a key of the client (DPoP, RFC 9449). At most one may be active. For every token request the
 * token endpoint asks for the key, lets the request be signed, repeats it once if the server asks for it (e.g. a
 * new DPoP nonce) and binds the key to the issued token set.
 */
interface ProofOfPossession
{
    /**
     * The key for a token request: the one of the authorization (transaction) or of the token set being refreshed,
     * otherwise a configured or new one.
     *
     * @throws OAuthException
     */
    public function keyForTokenRequest(?AuthorizationTransaction $transaction, ?TokenSet $previous): Jwk;

    /**
     * @throws OAuthException
     */
    public function proveTokenRequest(FormRequest $request, Jwk $key): FormRequest;

    /**
     * Whether the failed request should be sent once more, e.g. with the nonce the error response provided.
     */
    public function retryTokenRequest(ProtocolErrorException $error): bool;

    /**
     * Validates that the tokens were bound and returns them with the key.
     *
     * @throws OAuthException
     */
    public function bindTokenSet(TokenSet $tokens, Jwk $key, JsonResponse $response): TokenSet;
}
