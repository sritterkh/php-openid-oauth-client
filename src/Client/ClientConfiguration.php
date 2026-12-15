<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Client;

use Sritterkh\OAuth\ClientAuth\ClientAuthentication;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Extension\Extension;
use Sritterkh\OAuth\Extension\ExtensionRegistry;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Metadata\DiscoveryMode;
use Sritterkh\OAuth\Profile\EffectivePolicy;
use Sritterkh\OAuth\Profile\ProfileRegistry;
use Sritterkh\OAuth\Profile\SecurityProfile;

/**
 * The immutable, validated configuration of one OAuth client. It contains no secrets, only references to them.
 *
 * Create it with {@see builder()} or {@see fromArray()}. Building validates the configuration against the active
 * security profiles and reports all violations at once.
 */
final class ClientConfiguration
{
    /**
     * @param list<string>          $redirectUris
     * @param list<string>          $scopes
     * @param list<SecurityProfile> $profiles
     * @param list<Extension>       $extensions
     */
    private function __construct(
        public readonly string $name,
        public readonly string $issuer,
        public readonly string $clientId,
        public readonly ClientAuthentication $authentication,
        public readonly array $redirectUris,
        public readonly array $scopes,
        public readonly array $profiles,
        public readonly array $extensions,
        public readonly EffectivePolicy $policy,
        public readonly DiscoveryMode $discoveryMode,
        public readonly ?AuthorizationServerMetadata $staticMetadata,
        public readonly int $metadataCacheTtl,
    ) {}

    public static function builder(string $name): ClientConfigurationBuilder
    {
        return new ClientConfigurationBuilder($name);
    }

    /**
     * Creates a configuration from an array, e.g. parsed from YAML, a database record or a form.
     *
     * @param array<string, mixed> $config see the package documentation for the schema
     *
     * @throws ConfigurationException
     * @throws ProfileViolationException
     */
    public static function fromArray(string $name, array $config, ?ProfileRegistry $profiles = null, ?ExtensionRegistry $extensions = null): self
    {
        return ArrayConfigurationLoader::load($name, $config, $profiles ?? new ProfileRegistry(), $extensions ?? new ExtensionRegistry());
    }

    /**
     * @param list<string>          $redirectUris
     * @param list<string>          $scopes
     * @param list<SecurityProfile> $profiles
     * @param list<Extension>       $extensions
     *
     * @internal use the builder
     */
    public static function create(
        string $name,
        string $issuer,
        string $clientId,
        ClientAuthentication $authentication,
        array $redirectUris,
        array $scopes,
        array $profiles,
        array $extensions,
        EffectivePolicy $policy,
        DiscoveryMode $discoveryMode,
        ?AuthorizationServerMetadata $staticMetadata,
        int $metadataCacheTtl,
    ): self {
        return new self($name, $issuer, $clientId, $authentication, $redirectUris, $scopes, $profiles, $extensions, $policy, $discoveryMode, $staticMetadata, $metadataCacheTtl);
    }

    public function extension(string $key): ?Extension
    {
        foreach ($this->extensions as $extension) {
            if ($extension->key() === $key) {
                return $extension;
            }
        }

        return null;
    }

    public function hasExtension(string $key): bool
    {
        return $this->extension($key) !== null;
    }

    /**
     * The redirect URI to use: the given one if it is registered, otherwise the first registered one.
     *
     * @throws ConfigurationException
     */
    public function redirectUri(?string $requested = null): string
    {
        if ($requested !== null) {
            if (!\in_array($requested, $this->redirectUris, true)) {
                throw ConfigurationException::invalid(\sprintf('The redirect URI "%s" is not configured for the client "%s".', $requested, $this->name));
            }

            return $requested;
        }

        return $this->redirectUris[0] ?? throw ConfigurationException::invalid(\sprintf('The client "%s" has no redirect URI.', $this->name));
    }
}
