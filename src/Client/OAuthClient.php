<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Client;

use Authwerk\OAuth\Bearer\BearerTokenUsage;
use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationCodeFlow;
use Authwerk\OAuth\Grant\RefreshTokenGrant;
use Authwerk\OAuth\Http\Environment;
use Authwerk\OAuth\Introspection\TokenIntrospector;
use Authwerk\OAuth\Metadata\AuthorizationServerMetadata;
use Authwerk\OAuth\Metadata\MetadataResolver;
use Authwerk\OAuth\Revocation\TokenRevoker;

/**
 * Entry point to one configured OAuth client. Create as many as needed; instances share nothing but the environment.
 *
 *     $client = OAuthClient::create($configuration, $environment);
 *     $redirect = $client->authorizationCode()->start();
 */
final class OAuthClient
{
    private function __construct(public readonly ClientContext $context) {}

    public static function create(ClientConfiguration $configuration, Environment $environment, ?MetadataResolver $metadataResolver = null): self
    {
        return new self(new ClientContext($configuration, $environment, $metadataResolver));
    }

    public function configuration(): ClientConfiguration
    {
        return $this->context->configuration;
    }

    /**
     * The server metadata, checked for compatibility with the configuration.
     */
    public function metadata(): AuthorizationServerMetadata
    {
        return $this->context->metadata();
    }

    public function authorizationCode(): AuthorizationCodeFlow
    {
        return new AuthorizationCodeFlow($this->context);
    }

    public function refreshTokens(): RefreshTokenGrant
    {
        return new RefreshTokenGrant($this->context);
    }

    public function revocation(): TokenRevoker
    {
        return new TokenRevoker($this->context);
    }

    public function introspection(): TokenIntrospector
    {
        return new TokenIntrospector($this->context);
    }

    public function bearer(): BearerTokenUsage
    {
        return new BearerTokenUsage();
    }
}
