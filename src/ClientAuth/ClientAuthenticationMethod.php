<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\ClientAuth;

/**
 * Registered token endpoint authentication methods (RFC 7591 section 2, RFC 7523, RFC 8705, OpenID Connect Core 9).
 */
enum ClientAuthenticationMethod: string
{
    case None = 'none';
    case ClientSecretBasic = 'client_secret_basic';
    case ClientSecretPost = 'client_secret_post';
    case ClientSecretJwt = 'client_secret_jwt';
    case PrivateKeyJwt = 'private_key_jwt';
    case TlsClientAuth = 'tls_client_auth';
    case SelfSignedTlsClientAuth = 'self_signed_tls_client_auth';
}
