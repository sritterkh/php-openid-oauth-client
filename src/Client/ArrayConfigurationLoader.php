<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Client;

use Sritterkh\Jose\Algorithm\SignatureAlgorithm;
use Sritterkh\OAuth\ClientAuth\AutomaticClientAuthentication;
use Sritterkh\OAuth\ClientAuth\ClientAuthentication;
use Sritterkh\OAuth\ClientAuth\ClientSecretBasic;
use Sritterkh\OAuth\ClientAuth\ClientSecretJwt;
use Sritterkh\OAuth\ClientAuth\ClientSecretPost;
use Sritterkh\OAuth\ClientAuth\NoClientAuthentication;
use Sritterkh\OAuth\ClientAuth\PrivateKeyJwt;
use Sritterkh\OAuth\ClientAuth\TlsClientAuthentication;
use Sritterkh\OAuth\Credential\KeyReference;
use Sritterkh\OAuth\Credential\SecretReference;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\MetadataException;
use Sritterkh\OAuth\Extension\ExtensionRegistry;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Metadata\DiscoveryMode;
use Sritterkh\OAuth\Profile\ProfileRegistry;
use Sritterkh\OAuth\Profile\Setting;

/**
 * Loads a {@see ClientConfiguration} from the versioned array schema (version 1).
 *
 * Unknown keys are rejected, so typos never silently disable a setting.
 *
 * @internal use {@see ClientConfiguration::fromArray()}
 */
final class ArrayConfigurationLoader
{
    public const SCHEMA_VERSION = 1;

    private const KEYS = ['schema', 'issuer', 'discovery', 'metadata', 'metadata_cache_ttl', 'client', 'redirect_uris', 'scopes', 'profiles', 'settings', 'extensions'];
    private const CLIENT_KEYS = ['id', 'authentication'];
    private const AUTHENTICATION_KEYS = ['method', 'secret', 'key', 'key_passphrase', 'algorithm'];

    private function __construct() {}

    /**
     * @param array<string, mixed> $config
     */
    public static function load(string $name, array $config, ProfileRegistry $profiles, ExtensionRegistry $extensions): ClientConfiguration
    {
        self::assertKnownKeys($config, self::KEYS, $name);

        $schema = $config['schema'] ?? self::SCHEMA_VERSION;
        if ($schema !== self::SCHEMA_VERSION) {
            throw ConfigurationException::invalid(\sprintf('The configuration schema version %s is not supported (supported: %d).', json_encode($schema), self::SCHEMA_VERSION));
        }

        $builder = ClientConfiguration::builder($name);

        if (isset($config['issuer'])) {
            $discovery = DiscoveryMode::tryFrom(self::string($config, 'discovery', $name) ?? DiscoveryMode::Auto->value)
                ?? throw ConfigurationException::invalid(\sprintf('"discovery" must be one of: %s.', implode(', ', \array_map(static fn(DiscoveryMode $mode): string => $mode->value, DiscoveryMode::cases()))));
            $builder->issuer((string) self::string($config, 'issuer', $name), $discovery);
        }

        if (isset($config['metadata'])) {
            try {
                $builder->metadata(AuthorizationServerMetadata::fromArray(self::map($config, 'metadata', $name)));
            } catch (MetadataException $e) {
                throw ConfigurationException::invalid(\sprintf('The static metadata of the client "%s" is invalid: %s', $name, $e->getMessage()));
            }
        }

        if (isset($config['metadata_cache_ttl'])) {
            $builder->metadataCacheTtl(self::integer($config, 'metadata_cache_ttl', $name));
        }

        $client = self::map($config, 'client', $name);
        self::assertKnownKeys($client, self::CLIENT_KEYS, $name, 'client');
        $builder->clientId((string) self::string($client, 'id', $name));
        if (isset($client['authentication'])) {
            $builder->clientAuthentication(self::authentication(self::map($client, 'authentication', $name), $name));
        }

        foreach (self::stringList($config, 'redirect_uris', $name) as $redirectUri) {
            $builder->redirectUri($redirectUri);
        }

        $scopes = $config['scopes'] ?? [];
        $builder->scopes(...(\is_string($scopes) ? array_values(array_filter(explode(' ', $scopes), static fn(string $scope): bool => $scope !== '')) : self::stringList($config, 'scopes', $name)));

        foreach (self::stringList($config, 'profiles', $name) as $profile) {
            $builder->profile($profiles->get($profile));
        }

        foreach (self::map($config, 'settings', $name, optional: true) as $key => $value) {
            $setting = Setting::tryFrom($key) ?? throw ConfigurationException::invalid(\sprintf('The setting "%s" is unknown.', $key));
            if (!\is_bool($value) && !\is_int($value) && !(\is_array($value) && array_is_list($value) && array_filter($value, \is_string(...)) === $value)) {
                throw ConfigurationException::invalid(\sprintf('The setting "%s" must be a boolean, an integer or a list of strings.', $key));
            }
            /** @var list<string>|bool|int $value */
            $builder->setting($setting, $value);
        }

        foreach (self::map($config, 'extensions', $name, optional: true) as $key => $options) {
            if ($options === false) {
                continue;
            }
            if ($options !== true && (!\is_array($options) || ($options !== [] && array_is_list($options)))) {
                throw ConfigurationException::invalid(\sprintf('The options of the extension "%s" must be an object or true.', $key));
            }
            /** @var array<string, mixed> $options */
            $builder->enable($extensions->create($key, $options === true ? [] : $options));
        }

        return $builder->build();
    }

    /**
     * @param array<string, mixed> $config
     */
    private static function authentication(array $config, string $name): ClientAuthentication
    {
        self::assertKnownKeys($config, self::AUTHENTICATION_KEYS, $name, 'client.authentication');
        // without a method, given credentials are used: the strongest method they allow is negotiated
        $method = self::string($config, 'method', $name) ?? (isset($config['secret']) || isset($config['key']) ? 'auto' : 'none');
        $algorithmName = self::string($config, 'algorithm', $name);
        $algorithm = $algorithmName === null ? null : (SignatureAlgorithm::tryFrom($algorithmName)
            ?? throw ConfigurationException::invalid(\sprintf('The algorithm "%s" is not supported.', $algorithmName)));
        $secret = static fn(): SecretReference => SecretReference::fromString(
            self::string($config, 'secret', $name) ?? throw ConfigurationException::invalid(\sprintf('The authentication method "%s" requires "secret".', $method)),
        );

        return match ($method) {
            'auto' => new AutomaticClientAuthentication(
                isset($config['secret']) ? $secret() : null,
                isset($config['key']) ? self::keyReference($config, $name) : null,
            ),
            'none' => new NoClientAuthentication(),
            'client_secret_basic' => new ClientSecretBasic($secret()),
            'client_secret_post' => new ClientSecretPost($secret()),
            'client_secret_jwt' => new ClientSecretJwt($secret(), $algorithm),
            'private_key_jwt' => new PrivateKeyJwt(self::keyReference($config, $name), $algorithm),
            'tls_client_auth' => new TlsClientAuthentication(),
            'self_signed_tls_client_auth' => TlsClientAuthentication::selfSigned(),
            default => throw ConfigurationException::invalid(\sprintf('The client authentication method "%s" is not supported.', $method)),
        };
    }

    /**
     * @param array<string, mixed> $config
     */
    private static function keyReference(array $config, string $name): KeyReference
    {
        $reference = KeyReference::fromString(self::string($config, 'key', $name) ?? throw ConfigurationException::invalid('The authentication method "private_key_jwt" requires "key".'));
        $passphrase = self::string($config, 'key_passphrase', $name);

        return $passphrase === null ? $reference : $reference->withPassphrase(SecretReference::fromString($passphrase));
    }

    /**
     * @param array<string, mixed> $config
     * @param list<string>         $known
     */
    private static function assertKnownKeys(array $config, array $known, string $name, string $path = ''): void
    {
        $unknown = array_diff(array_keys($config), $known);
        if ($unknown !== []) {
            throw ConfigurationException::invalid(\sprintf(
                'The configuration of the client "%s" contains unknown keys: %s.',
                $name,
                implode(', ', \array_map(static fn(string $key): string => $path === '' ? $key : $path . '.' . $key, $unknown)),
            ));
        }
    }

    /**
     * @param array<string, mixed> $config
     */
    private static function string(array $config, string $key, string $name): ?string
    {
        $value = $config[$key] ?? null;
        if ($value !== null && (!\is_string($value) || $value === '')) {
            throw ConfigurationException::invalid(\sprintf('"%s" of the client "%s" must be a non-empty string.', $key, $name));
        }

        return $value;
    }

    /**
     * @param array<string, mixed> $config
     */
    private static function integer(array $config, string $key, string $name): int
    {
        $value = $config[$key] ?? null;

        return \is_int($value) ? $value : throw ConfigurationException::invalid(\sprintf('"%s" of the client "%s" must be an integer.', $key, $name));
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    private static function map(array $config, string $key, string $name, bool $optional = false): array
    {
        $value = $config[$key] ?? null;
        if ($value === null && $optional) {
            return [];
        }
        if (!\is_array($value) || ($value !== [] && array_is_list($value))) {
            throw ConfigurationException::invalid(\sprintf('"%s" of the client "%s" must be an object.', $key, $name));
        }

        /** @var array<string, mixed> $value */
        return $value;
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return list<string>
     */
    private static function stringList(array $config, string $key, string $name): array
    {
        $value = $config[$key] ?? [];
        if (!\is_array($value) || !array_is_list($value) || array_filter($value, \is_string(...)) !== $value) {
            throw ConfigurationException::invalid(\sprintf('"%s" of the client "%s" must be a list of strings.', $key, $name));
        }

        return $value;
    }
}
