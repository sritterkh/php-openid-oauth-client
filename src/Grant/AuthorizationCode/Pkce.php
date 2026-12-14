<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Grant\AuthorizationCode;

use Authwerk\Jose\Serialization\Base64Url;
use Authwerk\OAuth\Client\ClientContext;
use Authwerk\OAuth\Http\FormRequest;
use Authwerk\OAuth\Pipeline\AuthorizationRequestBuilder;
use Authwerk\OAuth\Pipeline\AuthorizationRequestContributor;
use Authwerk\OAuth\Pipeline\TokenRequestContributor;

/**
 * Proof Key for Code Exchange (RFC 7636) with the negotiated method; always used unless the legacy profile is active
 * and the server does not support any allowed method.
 *
 * The verifier has 256 bits of entropy (43 characters, section 4.1); S256 is preferred over "plain" (section 4.2).
 *
 * @internal built-in pipeline contributor
 */
final class Pkce implements AuthorizationRequestContributor, TokenRequestContributor
{
    public const VERIFIER = 'pkce_verifier';

    public function __construct(private readonly ClientContext $context) {}

    public function contributeToAuthorizationRequest(AuthorizationRequestBuilder $request): void
    {
        $method = $this->context->negotiated()->pkceMethod;
        if ($method === null) {
            return;
        }

        $verifier = Base64Url::encode(random_bytes(32));
        $request->set('code_challenge', $method === 'S256' ? Base64Url::encode(hash('sha256', $verifier, true)) : $verifier);
        $request->set('code_challenge_method', $method);
        $request->setTransactionData(self::VERIFIER, $verifier);
    }

    public function contributeToTokenRequest(FormRequest $request, ?AuthorizationTransaction $transaction): FormRequest
    {
        $verifier = $transaction?->string(self::VERIFIER);

        return $verifier === null ? $request : $request->withParameter('code_verifier', $verifier);
    }
}
