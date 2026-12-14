<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Tests\Pipeline;

use Authwerk\OAuth\Client\ClientContext;
use Authwerk\OAuth\Pipeline\AuthorizationRequestTransport;

final class FixedTransport implements AuthorizationRequestTransport
{
    public function createAuthorizationUrl(string $authorizationEndpoint, array $parameters, ClientContext $context): string
    {
        return 'https://op.example/fixed';
    }
}
