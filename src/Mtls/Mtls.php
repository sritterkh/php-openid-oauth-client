<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Mtls;

use Psr\Http\Client\ClientInterface;
use Sritterkh\OAuth\Client\ClientConfiguration;
use Sritterkh\OAuth\Client\ClientContext;
use Sritterkh\OAuth\Extension\Extension;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;

/**
 * Mutual TLS (RFC 8705): the client presents a certificate in the TLS handshake with the authorization server and
 * the resource servers. The certificate can authenticate the client ("tls_client_auth",
 * "self_signed_tls_client_auth") and binds the access tokens to it (section 3), so stolen tokens are useless
 * without the private key.
 *
 * PSR-18 has no notion of client certificates, so the extension takes an HTTP client configured with the
 * certificate. It is used for every request to the authorization server and through the resource client;
 * "mtls_endpoint_aliases" of the server (section 5) are applied automatically.
 *
 * ```php
 * // Symfony HttpClient
 * $client = new Psr18Client(HttpClient::create(['local_cert' => '/keys/client.crt', 'local_pk' => '/keys/client.key']));
 * // Guzzle
 * $client = new \GuzzleHttp\Client(['cert' => '/keys/client.crt', 'ssl_key' => '/keys/client.key']);
 *
 * ->enable(Mtls::withClient($client))
 * ->clientAuthentication(new TlsClientAuthentication())   // optional: authenticate with the certificate
 * ```
 */
final class Mtls implements Extension
{
    public const KEY = 'mtls';

    private function __construct(public readonly ClientInterface $httpClient) {}

    public static function withClient(ClientInterface $httpClient): self
    {
        return new self($httpClient);
    }

    public function key(): string
    {
        return self::KEY;
    }

    public function checkConfiguration(ClientConfiguration $configuration): array
    {
        return [];
    }

    public function checkMetadata(AuthorizationServerMetadata $metadata, ClientConfiguration $configuration): array
    {
        return [];
    }

    public function contributors(ClientContext $context): iterable
    {
        return [];
    }
}
