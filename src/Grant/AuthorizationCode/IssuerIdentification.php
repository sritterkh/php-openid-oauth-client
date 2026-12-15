<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\AuthorizationCode;

use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\IssuerMismatchException;
use Sritterkh\OAuth\Pipeline\AuthorizationResponseValidator;

/**
 * Authorization server issuer identification (RFC 9207), the defence against mix-up attacks.
 *
 * If the response contains "iss", it must be identical to the issuer the request was sent to. If the server
 * advertises support (or a profile requires it), "iss" must be present. The check also runs for error responses
 * (section 2.4).
 *
 * @internal built-in pipeline contributor
 */
final class IssuerIdentification implements AuthorizationResponseValidator
{
    public function __construct(private readonly ClientContext $context) {}

    public function validateAuthorizationResponse(array $parameters, AuthorizationTransaction $transaction): void
    {
        $issuer = $parameters['iss'] ?? null;

        if ($issuer !== null) {
            if ($issuer !== $transaction->issuer) {
                throw IssuerMismatchException::create($transaction->issuer, $issuer, 'authorization response');
            }

            return;
        }

        if ($this->context->negotiated()->issuerParameterRequired) {
            throw IssuerMismatchException::create($transaction->issuer, null, 'authorization response');
        }
    }
}
