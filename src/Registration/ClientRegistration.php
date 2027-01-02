<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Registration;

use SensitiveParameter;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Http\Transport;
use Sritterkh\OAuth\Http\UrlPolicy;
use Sritterkh\OAuth\Metadata\DiscoveryMetadataResolver;
use Sritterkh\OAuth\Metadata\DiscoveryMode;
use Sritterkh\OAuth\Metadata\MetadataResolver;
use Sritterkh\OAuth\Profile\Violation;

/**
 * Dynamic client registration (RFC 7591; OpenID Connect Dynamic Client Registration 1.0): registers a client at
 * runtime and returns its credentials. Use the result to build a client configuration.
 *
 * ```php
 * $registered = ClientRegistration::forIssuer('https://id.example.com', $environment)->register([
 *     'client_name' => 'Website',
 *     'redirect_uris' => ['https://www.example.com/callback'],
 *     'token_endpoint_auth_method' => 'client_secret_basic',
 * ], initialAccessToken: getenv('REGISTRATION_TOKEN'));
 * ```
 */
final class ClientRegistration
{
    private function __construct(
        private readonly MetadataResolver $metadata,
        private readonly Environment $environment,
    ) {}

    public static function forIssuer(string $issuer, Environment $environment, DiscoveryMode $mode = DiscoveryMode::Auto): self
    {
        return new self(new DiscoveryMetadataResolver($issuer, $environment, $mode), $environment);
    }

    public static function withMetadata(MetadataResolver $metadata, Environment $environment): self
    {
        return new self($metadata, $environment);
    }

    /**
     * @param array<string, mixed> $clientMetadata     client metadata (RFC 7591, section 2), e.g. redirect_uris
     * @param string|null          $initialAccessToken token authorizing the registration, if the server requires one
     *
     * @throws ProviderIncompatibleException if the server has no (secure) registration endpoint
     * @throws InvalidResponseException      if the response is invalid or changed the redirect URIs
     * @throws OAuthException
     */
    public function register(array $clientMetadata, #[SensitiveParameter] ?string $initialAccessToken = null): RegisteredClient
    {
        $metadata = $this->metadata->resolve();
        $endpoint = $metadata->registrationEndpoint();
        if ($endpoint === null || !UrlPolicy::isSecure($endpoint, true)) {
            throw new ProviderIncompatibleException($metadata->issuer, [new Violation('configuration', 'The server has no secure registration endpoint.')]);
        }

        $request = $this->environment->requestFactory->createRequest('POST', $endpoint)
            ->withHeader('Accept', 'application/json')
            ->withHeader('Content-Type', 'application/json')
            ->withBody($this->environment->streamFactory->createStream(json_encode($clientMetadata, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES)));
        if ($initialAccessToken !== null) {
            $request = $request->withHeader('Authorization', 'Bearer ' . $initialAccessToken);
        }

        $response = new Transport($this->environment)->sendForJson($request, 'registration endpoint');
        $client = RegisteredClient::fromResponse($response->data);

        // Redirect URIs decide where codes are delivered: a server must not silently replace them.
        $requested = $clientMetadata['redirect_uris'] ?? null;
        $registered = $client->metadata('redirect_uris');
        if (\is_array($requested) && \is_array($registered) && array_diff(array_filter($registered, \is_string(...)), array_filter($requested, \is_string(...))) !== []) {
            throw InvalidResponseException::create('The server registered other redirect URIs than requested.');
        }

        return $client;
    }
}
