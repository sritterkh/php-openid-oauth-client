<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Tests\Pipeline;

use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Authwerk\OAuth\Http\FormRequest;
use Authwerk\OAuth\Http\JsonResponse;
use Authwerk\OAuth\Pipeline\AuthorizationRequestBuilder;
use Authwerk\OAuth\Pipeline\AuthorizationRequestContributor;
use Authwerk\OAuth\Pipeline\AuthorizationResponseValidator;
use Authwerk\OAuth\Pipeline\TokenRequestContributor;
use Authwerk\OAuth\Pipeline\TokenResponseValidator;

final class RecordingContributor implements AuthorizationRequestContributor, AuthorizationResponseValidator, TokenRequestContributor, TokenResponseValidator
{
    /** @var list<string> */
    public array $calls = [];

    public function contributeToAuthorizationRequest(AuthorizationRequestBuilder $request): void
    {
        $this->calls[] = 'authorization request';
        $request->set('recorded', 'recorded');
    }

    public function validateAuthorizationResponse(array $parameters, AuthorizationTransaction $transaction): void
    {
        $this->calls[] = 'authorization response';
    }

    public function contributeToTokenRequest(FormRequest $request, ?AuthorizationTransaction $transaction): FormRequest
    {
        $this->calls[] = 'token request';

        return $request->withParameter('recorded', 'yes');
    }

    public function validateTokenResponse(JsonResponse $response, ?AuthorizationTransaction $transaction): void
    {
        $this->calls[] = 'token response';
    }
}
