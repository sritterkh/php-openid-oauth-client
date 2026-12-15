<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Pipeline;

use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Http\JsonResponse;
use Sritterkh\OAuth\Pipeline\AuthorizationRequestBuilder;
use Sritterkh\OAuth\Pipeline\AuthorizationRequestContributor;
use Sritterkh\OAuth\Pipeline\AuthorizationResponseValidator;
use Sritterkh\OAuth\Pipeline\TokenRequestContributor;
use Sritterkh\OAuth\Pipeline\TokenResponseValidator;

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
