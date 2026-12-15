<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Pipeline;

use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Pipeline\AuthorizationRequestTransport;

final class FixedTransport implements AuthorizationRequestTransport
{
    public function createAuthorizationUrl(string $authorizationEndpoint, array $parameters, ClientContext $context): string
    {
        return 'https://op.example/fixed';
    }
}
