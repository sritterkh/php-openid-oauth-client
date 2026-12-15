<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\TokenExchange;

/**
 * Token type identifiers of RFC 8693, section 3.
 */
final class TokenType
{
    public const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
    public const REFRESH_TOKEN = 'urn:ietf:params:oauth:token-type:refresh_token';
    public const ID_TOKEN = 'urn:ietf:params:oauth:token-type:id_token';
    public const SAML1 = 'urn:ietf:params:oauth:token-type:saml1';
    public const SAML2 = 'urn:ietf:params:oauth:token-type:saml2';
    public const JWT = 'urn:ietf:params:oauth:token-type:jwt';

    private function __construct() {}
}
