<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Fixtures;

use Nyholm\Psr7\Factory\Psr17Factory;
use Sritterkh\Jose\WebToken\WebTokenJoseProvider;
use Sritterkh\OAuth\Credential\DefaultKeyProvider;
use Sritterkh\OAuth\Http\Environment;

/**
 * Builds an {@see Environment} with test doubles and exposes them for assertions.
 */
final class TestEnvironment
{
    public readonly MockHttpClient $http;
    public readonly ArrayCache $cache;
    public readonly FrozenClock $clock;
    public readonly Environment $environment;

    public function __construct()
    {
        $this->http = new MockHttpClient();
        $this->cache = new ArrayCache();
        $this->clock = new FrozenClock();
        $factory = new Psr17Factory();
        $this->environment = new Environment(
            $this->http,
            $factory,
            $factory,
            $this->cache,
            new WebTokenJoseProvider(),
            $this->clock,
            new DefaultKeyProvider(),
        );
    }
}
