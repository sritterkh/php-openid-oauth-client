<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Extension;

use Closure;
use Sritterkh\OAuth\Dpop\Dpop;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Jar\Jar;

/**
 * Creates extensions from array configurations. Register a factory per extension key.
 */
final class ExtensionRegistry
{
    /** @var array<string, Closure(array<string, mixed>): Extension> */
    private array $factories = [];

    /**
     * Built-in extensions are registered: "jar", "dpop". "mtls" needs an HTTP client and is enabled in code.
     */
    public function __construct()
    {
        $this->register(Jar::KEY, Jar::fromArray(...));
        $this->register(Dpop::KEY, Dpop::fromArray(...));
    }

    /**
     * @param Closure(array<string, mixed>): Extension $factory receives the extension's options
     */
    public function register(string $key, Closure $factory): void
    {
        $this->factories[$key] = $factory;
    }

    /**
     * @param array<string, mixed> $options
     *
     * @throws ConfigurationException
     */
    public function create(string $key, array $options): Extension
    {
        $factory = $this->factories[$key] ?? throw ConfigurationException::invalid(\sprintf('The extension "%s" is unknown.', $key));
        $extension = $factory($options);
        if ($extension->key() !== $key) {
            throw ConfigurationException::invalid(\sprintf('The factory for "%s" created the extension "%s".', $key, $extension->key()));
        }

        return $extension;
    }
}
