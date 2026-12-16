<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Pipeline;

use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Grant\AuthorizationCode\IssuerIdentification;
use Sritterkh\OAuth\Grant\AuthorizationCode\Pkce;
use Sritterkh\OAuth\Grant\AuthorizationCode\PushedAuthorizationRequestTransport;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Http\JsonResponse;

/**
 * The contributors of all built-in features and enabled extensions, sorted by stage.
 *
 * Built-in contributors (PKCE, RFC 9207 issuer identification) run first, followed by extensions in the order in
 * which they were enabled. If pushed authorization requests were negotiated, the built-in PAR transport is used.
 *
 * @internal not covered by the backward compatibility promise; used by the sritterkh packages
 */
final class Pipeline
{
    /** @var list<AuthorizationRequestContributor> */
    private array $authorizationRequestContributors = [];

    /** @var list<AuthorizationResponseValidator> */
    private array $authorizationResponseValidators = [];

    /** @var list<TokenRequestContributor> */
    private array $tokenRequestContributors = [];

    /** @var list<TokenResponseValidator> */
    private array $tokenResponseValidators = [];

    private AuthorizationRequestTransport $authorizationRequestTransport;

    private ?ProofOfPossession $proofOfPossession = null;

    /**
     * @param iterable<object> $contributors
     *
     * @throws ConfigurationException if more than one authorization request transport is contributed
     */
    public function __construct(iterable $contributors)
    {
        $transport = null;
        foreach ($contributors as $contributor) {
            if ($contributor instanceof AuthorizationRequestContributor) {
                $this->authorizationRequestContributors[] = $contributor;
            }
            if ($contributor instanceof AuthorizationResponseValidator) {
                $this->authorizationResponseValidators[] = $contributor;
            }
            if ($contributor instanceof TokenRequestContributor) {
                $this->tokenRequestContributors[] = $contributor;
            }
            if ($contributor instanceof TokenResponseValidator) {
                $this->tokenResponseValidators[] = $contributor;
            }
            if ($contributor instanceof ProofOfPossession) {
                if ($this->proofOfPossession !== null) {
                    throw ConfigurationException::invalid(\sprintf('Only one proof-of-possession mechanism can be active (%s and %s).', $this->proofOfPossession::class, $contributor::class));
                }
                $this->proofOfPossession = $contributor;
            }
            if ($contributor instanceof AuthorizationRequestTransport) {
                if ($transport !== null) {
                    throw ConfigurationException::invalid(\sprintf(
                        'Only one authorization request transport can be active (%s and %s).',
                        $transport::class,
                        $contributor::class,
                    ));
                }
                $transport = $contributor;
            }
        }

        $this->authorizationRequestTransport = $transport ?? new QueryAuthorizationRequestTransport();
    }

    public static function forContext(ClientContext $context): self
    {
        $contributors = [new Pkce($context), new IssuerIdentification($context)];
        foreach ($context->configuration->extensions as $extension) {
            foreach ($extension->contributors($context) as $contributor) {
                $contributors[] = $contributor;
            }
        }
        // An extension's transport (e.g. JAR) handles PAR itself.
        $extensionTransport = array_filter($contributors, static fn(object $contributor): bool => $contributor instanceof AuthorizationRequestTransport) !== [];
        if ($context->negotiated()->pushedAuthorizationRequests && !$extensionTransport) {
            $contributors[] = new PushedAuthorizationRequestTransport();
        }

        return new self($contributors);
    }

    public function contributeToAuthorizationRequest(AuthorizationRequestBuilder $request): void
    {
        foreach ($this->authorizationRequestContributors as $contributor) {
            $contributor->contributeToAuthorizationRequest($request);
        }
    }

    public function proofOfPossession(): ?ProofOfPossession
    {
        return $this->proofOfPossession;
    }

    public function authorizationRequestTransport(): AuthorizationRequestTransport
    {
        return $this->authorizationRequestTransport;
    }

    /**
     * @param array<string, string> $parameters
     */
    public function validateAuthorizationResponse(array $parameters, AuthorizationTransaction $transaction): void
    {
        foreach ($this->authorizationResponseValidators as $validator) {
            $validator->validateAuthorizationResponse($parameters, $transaction);
        }
    }

    public function contributeToTokenRequest(FormRequest $request, ?AuthorizationTransaction $transaction): FormRequest
    {
        foreach ($this->tokenRequestContributors as $contributor) {
            $request = $contributor->contributeToTokenRequest($request, $transaction);
        }

        return $request;
    }

    public function validateTokenResponse(JsonResponse $response, ?AuthorizationTransaction $transaction): void
    {
        foreach ($this->tokenResponseValidators as $validator) {
            $validator->validateTokenResponse($response, $transaction);
        }
    }
}
