<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Dpop;

use LogicException;
use Sritterkh\Jose\Exception\JoseException;
use Sritterkh\Jose\Jwk\Jwk;
use Sritterkh\Jose\Jwk\KeySelector;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\ProtocolErrorException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Http\JsonResponse;
use Sritterkh\OAuth\Pipeline\AuthorizationRequestBuilder;
use Sritterkh\OAuth\Pipeline\AuthorizationRequestContributor;
use Sritterkh\OAuth\Pipeline\ProofOfPossession;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OAuth\Token\TokenSet;

/**
 * Binds the authorization code (section 10) and the tokens (sections 5 and 7) to the DPoP key.
 *
 * @internal contributed by {@see Dpop}
 */
final class DpopBinding implements AuthorizationRequestContributor, ProofOfPossession
{
    public const TRANSACTION_KEY = 'dpop_key';

    private ?Jwk $configuredKey = null;

    public function __construct(
        private readonly Dpop $dpop,
        private readonly ClientContext $context,
        private readonly DpopProofs $proofs,
    ) {}

    /**
     * Section 10: "dpop_jkt" binds the authorization code to the key, so only its holder can redeem the code.
     */
    public function contributeToAuthorizationRequest(AuthorizationRequestBuilder $request): void
    {
        $key = $this->dpop->key !== null ? $this->configuredKey() : $this->generateKey();
        $request->set('dpop_jkt', $key->thumbprint());
        if ($this->dpop->key === null) {
            $request->setTransactionData(self::TRANSACTION_KEY, json_encode($key->toArray(), \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES));
        }
    }

    public function keyForTokenRequest(?AuthorizationTransaction $transaction, ?TokenSet $previous): Jwk
    {
        if ($previous?->proofKey !== null) {
            return $previous->proofKey;
        }
        $stored = $transaction?->string(self::TRANSACTION_KEY);
        if ($stored !== null) {
            try {
                return Jwk::fromJson($stored);
            } catch (JoseException $e) {
                throw new ConfigurationException('The DPoP key of the transaction is invalid.', ErrorCode::ConfigurationInvalid, [], $e);
            }
        }

        return $this->dpop->key !== null ? $this->configuredKey() : $this->generateKey();
    }

    public function proveTokenRequest(FormRequest $request, Jwk $key): FormRequest
    {
        return $request->withHeader(DpopProofs::HEADER, $this->proofs->create($key, 'POST', $request->uri));
    }

    /**
     * Section 8: the server asks for a nonce with the error "use_dpop_nonce" and the DPoP-Nonce header.
     */
    public function retryTokenRequest(ProtocolErrorException $error): bool
    {
        $response = $error->response();

        return $error->error === 'use_dpop_nonce'
            && $response !== null
            && $this->proofs->rememberNonce((string) $this->context->metadata()->tokenEndpoint(), $response);
    }

    public function bindTokenSet(TokenSet $tokens, Jwk $key, JsonResponse $response): TokenSet
    {
        $this->proofs->rememberNonce((string) $this->context->metadata()->tokenEndpoint(), $response->response);

        if (!$tokens->isDpop()) {
            if ($this->dpop->required) {
                throw InvalidResponseException::create(\sprintf('The token response has the token type "%s"; DPoP-bound tokens are required (RFC 9449, section 5).', $tokens->tokenType));
            }

            return $tokens;
        }

        return $tokens->withProofKey($key);
    }

    private function generateKey(): Jwk
    {
        $algorithm = $this->negotiated()[0] ?? throw $this->noAlgorithm();

        try {
            $key = $this->context->environment->jose->keyGenerator()->generateSigningKey($algorithm);
        } catch (JoseException $e) {
            throw new ConfigurationException('No DPoP key could be generated: ' . $e->getMessage(), ErrorCode::ConfigurationInvalid, [], $e);
        }

        return Jwk::fromArray(['alg' => $algorithm->value] + $key->toArray());
    }

    private function configuredKey(): Jwk
    {
        if ($this->configuredKey !== null) {
            return $this->configuredKey;
        }
        $keys = $this->context->environment->keys->keys($this->dpop->key ?? throw new LogicException('No configured key.'));
        foreach ($this->negotiated() as $algorithm) {
            $key = KeySelector::forSigning($keys, $algorithm)[0] ?? null;
            if ($key !== null) {
                return $this->configuredKey = Jwk::fromArray(['alg' => $algorithm->value] + $key->toArray());
            }
        }

        throw $this->noAlgorithm();
    }

    /**
     * @return list<\Sritterkh\Jose\Algorithm\SignatureAlgorithm>
     */
    private function negotiated(): array
    {
        $supported = $this->context->metadata()->dpopSigningAlgValuesSupported();

        return array_values(array_filter(
            $this->dpop->candidates($this->context->configuration),
            static fn($algorithm): bool => $supported === null || \in_array($algorithm->value, $supported, true),
        ));
    }

    private function noAlgorithm(): ProviderIncompatibleException
    {
        return new ProviderIncompatibleException($this->context->metadata()->issuer, [
            new Violation(Dpop::KEY, 'No DPoP algorithm is supported by the key, the active profiles and the server.'),
        ]);
    }
}
