<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Client;

use Sritterkh\OAuth\Bearer\BearerTokenUsage;
use Sritterkh\OAuth\Grant\AuthorizationCode\AuthorizationCodeFlow;
use Sritterkh\OAuth\Grant\ClientCredentialsGrant;
use Sritterkh\OAuth\Grant\DeviceAuthorization\DeviceAuthorizationFlow;
use Sritterkh\OAuth\Grant\JwtBearer\JwtBearerGrant;
use Sritterkh\OAuth\Grant\RefreshTokenGrant;
use Sritterkh\OAuth\Grant\TokenExchange\TokenExchangeGrant;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Introspection\TokenIntrospector;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Metadata\MetadataResolver;
use Sritterkh\OAuth\Resource\ResourceClient;
use Sritterkh\OAuth\Revocation\TokenRevoker;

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

    public function clientCredentials(): ClientCredentialsGrant
    {
        return new ClientCredentialsGrant($this->context);
    }

    public function deviceAuthorization(): DeviceAuthorizationFlow
    {
        return new DeviceAuthorizationFlow($this->context);
    }

    public function tokenExchange(): TokenExchangeGrant
    {
        return new TokenExchangeGrant($this->context);
    }

    public function jwtBearer(): JwtBearerGrant
    {
        return new JwtBearerGrant($this->context);
    }

    public function revocation(): TokenRevoker
    {
        return new TokenRevoker($this->context);
    }

    public function introspection(): TokenIntrospector
    {
        return new TokenIntrospector($this->context);
    }

    /**
     * Requests to protected resources with bearer or DPoP-bound access tokens.
     */
    public function resources(): ResourceClient
    {
        return new ResourceClient($this->context);
    }

    public function bearer(): BearerTokenUsage
    {
        return new BearerTokenUsage();
    }
}
