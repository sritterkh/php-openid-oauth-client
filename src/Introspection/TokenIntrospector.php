<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Introspection;

use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OAuth\Token\TokenTypeHint;

/**
 * Asks the authorization server about the state of a token (RFC 7662).
 */
final class TokenIntrospector
{
    public function __construct(private readonly ClientContext $context) {}

    /**
     * @throws OAuthException
     */
    public function introspect(string $token, ?TokenTypeHint $hint = null): IntrospectionResult
    {
        $metadata = $this->context->metadata();
        $endpoint = $metadata->introspectionEndpoint() ?? throw new ProviderIncompatibleException(
            $metadata->issuer,
            [new Violation('configuration', 'The server has no introspection endpoint.')],
        );

        $request = new FormRequest($endpoint, ['token' => $token]);
        if ($hint !== null) {
            $request = $request->withParameter('token_type_hint', $hint->value);
        }

        $response = $this->context->transport->postForm($this->context->authenticate($request), 'introspection endpoint');
        $active = $response->data['active'] ?? null;
        if (!\is_bool($active)) {
            throw InvalidResponseException::create('The introspection response has no boolean "active" member.');
        }

        return new IntrospectionResult($active, $response->data);
    }
}
