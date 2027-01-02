<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Client;

use BackedEnum;
use Sritterkh\OAuth\ClientAuth\ClientAuthentication;
use Sritterkh\OAuth\ClientAuth\ClientAuthenticationMethod;
use Sritterkh\OAuth\ClientAuth\NoClientAuthentication;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Extension\Extension;
use Sritterkh\OAuth\Http\UrlPolicy;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Metadata\DiscoveryMode;
use Sritterkh\OAuth\Profile\EffectivePolicy;
use Sritterkh\OAuth\Profile\SecurityProfile;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Profile\Violation;

/**
 * Fluent builder for {@see ClientConfiguration}.
 */
final class ClientConfigurationBuilder
{
    private ?string $issuer = null;
    private ?string $clientId = null;
    private ClientAuthentication $authentication;

    /** @var list<string> */
    private array $redirectUris = [];

    /** @var list<string> */
    private array $scopes = [];

    /** @var list<SecurityProfile> */
    private array $profiles = [];

    /** @var array<string, Extension> */
    private array $extensions = [];

    /** @var array<string, list<string|BackedEnum>|bool|int> */
    private array $settings = [];

    private DiscoveryMode $discoveryMode = DiscoveryMode::Auto;
    private ?AuthorizationServerMetadata $staticMetadata = null;
    private int $metadataCacheTtl = 3600;

    public function __construct(private readonly string $name)
    {
        $this->authentication = new NoClientAuthentication();
    }

    /**
     * The issuer identifier of the authorization server; its metadata is discovered.
     */
    public function issuer(string $issuer, DiscoveryMode $mode = DiscoveryMode::Auto): self
    {
        $this->issuer = $issuer;
        $this->discoveryMode = $mode;

        return $this;
    }

    /**
     * Uses the given metadata instead of discovery.
     */
    public function metadata(AuthorizationServerMetadata $metadata): self
    {
        $this->staticMetadata = $metadata;

        return $this;
    }

    public function metadataCacheTtl(int $seconds): self
    {
        $this->metadataCacheTtl = $seconds;

        return $this;
    }

    public function clientId(string $clientId): self
    {
        $this->clientId = $clientId;

        return $this;
    }

    public function clientAuthentication(ClientAuthentication $authentication): self
    {
        $this->authentication = $authentication;

        return $this;
    }

    /**
     * Adds a redirect URI. The first one is the default.
     */
    public function redirectUri(string $redirectUri): self
    {
        if (!\in_array($redirectUri, $this->redirectUris, true)) {
            $this->redirectUris[] = $redirectUri;
        }

        return $this;
    }

    /**
     * Default scopes for authorization requests.
     */
    public function scopes(string ...$scopes): self
    {
        $this->scopes = array_values(array_unique($scopes));

        return $this;
    }

    public function profile(SecurityProfile ...$profiles): self
    {
        foreach ($profiles as $profile) {
            $this->profiles[] = $profile;
        }

        return $this;
    }

    public function enable(Extension ...$extensions): self
    {
        foreach ($extensions as $extension) {
            $this->extensions[$extension->key()] = $extension;
        }

        return $this;
    }

    /**
     * Sets a security setting. The value must satisfy the active profiles.
     *
     * @param list<string|BackedEnum>|bool|int $value
     */
    public function setting(Setting $setting, array|bool|int $value): self
    {
        $this->settings[$setting->value] = $value;

        return $this;
    }

    /**
     * @throws ConfigurationException    if required values are missing or malformed
     * @throws ProfileViolationException if the configuration violates the active profiles
     */
    public function build(): ClientConfiguration
    {
        $issuer = $this->staticMetadata !== null ? $this->staticMetadata->issuer : $this->issuer;
        if ($issuer === null || !UrlPolicy::isAbsoluteHttpUrl($issuer) || str_contains($issuer, '?')) {
            throw ConfigurationException::invalid(\sprintf('The client "%s" needs an issuer: an absolute URL without query and fragment.', $this->name));
        }
        if ($this->issuer !== null && $this->staticMetadata !== null && $this->issuer !== $this->staticMetadata->issuer) {
            throw ConfigurationException::invalid(\sprintf('The issuer of the client "%s" does not match the issuer of its metadata.', $this->name));
        }
        if ($this->clientId === null || $this->clientId === '') {
            throw ConfigurationException::invalid(\sprintf('The client "%s" needs a client ID.', $this->name));
        }
        foreach ($this->redirectUris as $redirectUri) {
            if (!UrlPolicy::isAbsoluteHttpUrl($redirectUri)) {
                throw ConfigurationException::invalid(\sprintf('The redirect URI "%s" must be an absolute http(s) URL without fragment.', $redirectUri));
            }
        }
        if ($this->metadataCacheTtl < 0) {
            throw ConfigurationException::invalid('The metadata cache TTL must not be negative.');
        }

        $policy = EffectivePolicy::create($this->profiles, $this->settings);

        $configuration = ClientConfiguration::create(
            $this->name,
            $issuer,
            $this->clientId,
            $this->authentication,
            $this->redirectUris,
            $this->scopes,
            $this->profiles,
            array_values($this->extensions),
            $policy,
            $this->discoveryMode,
            $this->staticMetadata,
            $this->metadataCacheTtl,
        );

        $violations = self::violations($configuration);
        if ($violations !== []) {
            throw new ProfileViolationException($violations);
        }

        return $configuration;
    }

    /**
     * @return list<Violation>
     */
    private static function violations(ClientConfiguration $configuration): array
    {
        $policy = $configuration->policy;
        $violations = [];

        if (!UrlPolicy::isSecure($configuration->issuer, $policy->requireHttps())) {
            $violations[] = new Violation('baseline', \sprintf('The issuer "%s" must use https.', $configuration->issuer), Setting::RequireHttps->value);
        }
        foreach ($configuration->redirectUris as $redirectUri) {
            if (!UrlPolicy::isSecure($redirectUri, $policy->requireHttps())) {
                $violations[] = new Violation('baseline', \sprintf('The redirect URI "%s" must use https (or a loopback address).', $redirectUri), Setting::RequireHttps->value);
            }
        }

        if ($policy->requirePushedAuthorizationRequests() && !$policy->usePushedAuthorizationRequests()) {
            $violations[] = new Violation('configuration', 'Pushed authorization requests are required, so they cannot be disabled.', Setting::PushedAuthorizationRequests->value);
        }

        $methods = $configuration->authentication->methods();
        $allowed = array_filter($methods, $policy->allowsClientAuthenticationMethod(...));
        if ($allowed === []) {
            $violations[] = new Violation('profiles', \sprintf(
                'The client authentication method "%s" is not allowed.',
                implode('", "', \array_map(static fn(ClientAuthenticationMethod $method): string => $method->value, $methods)),
            ), Setting::ClientAuthenticationMethods->value);
        }
        foreach ($allowed as $method) {
            if (\in_array($method, [ClientAuthenticationMethod::TlsClientAuth, ClientAuthenticationMethod::SelfSignedTlsClientAuth], true) && !$configuration->hasExtension('mtls')) {
                $violations[] = new Violation('configuration', \sprintf('The client authentication method "%s" requires the "mtls" extension.', $method->value));
            }
        }
        foreach ($configuration->authentication->validate($policy) as $message) {
            $violations[] = new Violation('configuration', $message);
        }

        $extensionKeys = \array_map(static fn(Extension $extension): string => $extension->key(), $configuration->extensions);
        $violations = [...$violations, ...$policy->checkExtensions($extensionKeys)];

        foreach ($configuration->extensions as $extension) {
            foreach ($extension->checkConfiguration($configuration) as $message) {
                $violations[] = new Violation($extension->key(), $message);
            }
        }

        foreach ($policy->constraints() as ['profile' => $profile, 'constraint' => $constraint]) {
            foreach ($constraint->checkConfiguration($configuration) as $message) {
                $violations[] = new Violation($profile, $message);
            }
        }

        return $violations;
    }
}
