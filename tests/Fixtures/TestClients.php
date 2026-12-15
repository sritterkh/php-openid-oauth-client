<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Fixtures;

use Closure;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientConfigurationBuilder;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\ClientAuth\ClientSecretBasic;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;

/**
 * Standard metadata and configurations for tests.
 */
final class TestClients
{
    public const ISSUER = 'https://op.example';
    public const CLIENT_ID = 'client-1';
    public const SECRET = 'client-secret';
    public const REDIRECT_URI = 'https://rp.example/callback';

    private function __construct() {}

    /**
     * @param array<string, mixed> $overrides
     *
     * @return array<string, mixed>
     */
    public static function metadataArray(array $overrides = []): array
    {
        return array_filter($overrides + [
            'issuer' => self::ISSUER,
            'authorization_endpoint' => self::ISSUER . '/authorize',
            'token_endpoint' => self::ISSUER . '/token',
            'revocation_endpoint' => self::ISSUER . '/revoke',
            'introspection_endpoint' => self::ISSUER . '/introspect',
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post', 'client_secret_jwt', 'private_key_jwt'],
            'code_challenge_methods_supported' => ['S256'],
        ], static fn(mixed $value): bool => $value !== null);
    }

    /**
     * @param array<string, mixed>                              $metadata overrides for the metadata
     * @param (Closure(ClientConfigurationBuilder): mixed)|null $customize
     */
    public static function configuration(array $metadata = [], ?Closure $customize = null): ClientConfiguration
    {
        $builder = ClientConfiguration::builder('test')
            ->metadata(AuthorizationServerMetadata::fromArray(self::metadataArray($metadata)))
            ->clientId(self::CLIENT_ID)
            ->clientAuthentication(new ClientSecretBasic(SecretReference::plain(self::SECRET)))
            ->redirectUri(self::REDIRECT_URI)
            ->scopes('api', 'offline_access');

        if ($customize !== null) {
            $customize($builder);
        }

        return $builder->build();
    }

    public static function context(TestEnvironment $test, ?ClientConfiguration $configuration = null): ClientContext
    {
        return new ClientContext($configuration ?? self::configuration(), $test->environment);
    }
}
