<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Client;

use Sritterkh\OAuth\ClientAuth\ClientAuthenticationContext;
use Sritterkh\OAuth\Exception\MetadataException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Exception\TransportException;
use Sritterkh\OAuth\Extension\Extension;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Http\Transport;
use Sritterkh\OAuth\Http\UrlPolicy;
use Sritterkh\OAuth\Jar\Jar;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Metadata\DiscoveryMetadataResolver;
use Sritterkh\OAuth\Metadata\MetadataResolver;
use Sritterkh\OAuth\Metadata\StaticMetadataResolver;
use Sritterkh\OAuth\Mtls\Mtls;
use Sritterkh\OAuth\Pipeline\Pipeline;
use Sritterkh\OAuth\Profile\Setting;
use Sritterkh\OAuth\Profile\Violation;
use Sritterkh\OAuth\Security\NegotiatedSecurity;
use Sritterkh\OAuth\Security\SecurityNegotiator;

/**
 * Everything a protocol flow of one client needs: configuration, environment, metadata, pipeline and transport.
 *
 * Metadata is checked for compatibility with the configuration and the profiles once, on first use.
 */
final class ClientContext
{
    public readonly MetadataResolver $metadataResolver;
    public readonly Transport $transport;
    private ?AuthorizationServerMetadata $resolvedMetadata = null;
    private ?AuthorizationServerMetadata $checkedMetadata = null;
    private readonly ?Mtls $mtls;
    private ?NegotiatedSecurity $negotiated = null;
    private ?Pipeline $pipeline = null;

    public function __construct(
        public readonly ClientConfiguration $configuration,
        public readonly Environment $environment,
        ?MetadataResolver $metadataResolver = null,
    ) {
        $this->metadataResolver = $metadataResolver ?? ($configuration->staticMetadata !== null
            ? new StaticMetadataResolver($configuration->staticMetadata)
            : new DiscoveryMetadataResolver($configuration->issuer, $environment, $configuration->discoveryMode, $configuration->metadataCacheTtl));
        $mtls = array_values(array_filter($configuration->extensions, static fn(Extension $extension): bool => $extension instanceof Mtls))[0] ?? null;
        $this->mtls = $mtls instanceof Mtls ? $mtls : null;
        // With mutual TLS, every request to the server presents the client certificate (RFC 8705).
        $this->transport = new Transport($this->mtls === null ? $environment : $environment->withHttpClient($this->mtls->httpClient));
    }

    /**
     * @throws MetadataException
     * @throws TransportException
     * @throws ProviderIncompatibleException
     */
    public function metadata(): AuthorizationServerMetadata
    {
        $resolved = $this->metadataResolver->resolve();
        if ($resolved === $this->resolvedMetadata && $this->checkedMetadata !== null) {
            return $this->checkedMetadata;
        }

        $metadata = $this->mtls === null ? $resolved : $resolved->withMtlsEndpointAliases();
        if ($metadata !== $this->checkedMetadata) {
            $this->assertCompatible($metadata);
            $this->negotiated = new SecurityNegotiator($this->environment)->negotiate($this->configuration, $metadata);
            $this->checkedMetadata = $metadata;
            $this->resolvedMetadata = $resolved;
        }

        return $metadata;
    }

    /**
     * The strongest protocol options supported by configuration, profiles, credentials and server.
     *
     * @throws ProviderIncompatibleException if no acceptable combination exists
     */
    public function negotiated(): NegotiatedSecurity
    {
        $this->metadata();
        \assert($this->negotiated !== null);

        return $this->negotiated;
    }

    public function pipeline(): Pipeline
    {
        return $this->pipeline ??= Pipeline::forContext($this);
    }

    /**
     * Adds client authentication to a request for an endpoint of the authorization server.
     */
    public function authenticate(FormRequest $request): FormRequest
    {
        $negotiated = $this->negotiated();

        return $this->configuration->authentication->authenticate($request, new ClientAuthenticationContext(
            $this->configuration->clientId,
            $this->metadata(),
            $this->configuration->policy,
            $this->environment,
            $negotiated->clientAuthenticationMethod,
            $negotiated->clientAssertionAlgorithm,
        ));
    }

    /**
     * @throws ProviderIncompatibleException
     */
    private function assertCompatible(AuthorizationServerMetadata $metadata): void
    {
        $configuration = $this->configuration;
        $policy = $configuration->policy;
        $violations = [];

        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'revocation_endpoint', 'introspection_endpoint', 'pushed_authorization_request_endpoint', 'device_authorization_endpoint'] as $endpoint) {
            $url = $metadata->get($endpoint);
            if (\is_string($url) && !UrlPolicy::isSecure($url, $policy->requireHttps())) {
                $violations[] = new Violation('baseline', \sprintf('The %s "%s" must use https.', str_replace('_', ' ', $endpoint), $url), Setting::RequireHttps->value);
            }
        }

        $pkceMethods = $metadata->codeChallengeMethodsSupported();
        if ($policy->requirePkce() && $pkceMethods !== null && array_intersect($policy->pkceMethods(), $pkceMethods) === []) {
            $violations[] = new Violation('profiles', \sprintf('PKCE is required, but the server supports none of the allowed methods (%s).', implode(', ', $policy->pkceMethods())), Setting::RequirePkce->value);
        }

        if ($policy->requirePushedAuthorizationRequests() && $metadata->pushedAuthorizationRequestEndpoint() === null) {
            $violations[] = new Violation('profiles', 'Pushed authorization requests are required, but the server has no PAR endpoint (RFC 9126).', Setting::RequirePushedAuthorizationRequests->value);
        }

        if ($policy->requireIssuerParameter() && !$metadata->authorizationResponseIssParameterSupported()) {
            $violations[] = new Violation('profiles', 'The server must include "iss" in authorization responses (RFC 9207).', Setting::RequireIssuerParameter->value);
        }

        if ($metadata->requireSignedRequestObject() && !\in_array(Jar::KEY, \array_map(static fn(Extension $extension): string => $extension->key(), $configuration->extensions), true)) {
            $violations[] = new Violation('configuration', 'The server requires signed request objects (RFC 9101, section 10.5): enable the "jar" extension.');
        }

        foreach ($configuration->extensions as $extension) {
            foreach ($extension->checkMetadata($metadata, $configuration) as $message) {
                $violations[] = new Violation($extension->key(), $message);
            }
        }

        foreach ($policy->constraints() as ['profile' => $profile, 'constraint' => $constraint]) {
            foreach ($constraint->checkMetadata($metadata, $configuration) as $message) {
                $violations[] = new Violation($profile, $message);
            }
        }

        if ($violations !== []) {
            $this->environment->logger->error('The authorization server {issuer} is incompatible with the client {client}.', [
                'issuer' => $metadata->issuer,
                'client' => $configuration->name,
            ]);

            throw new ProviderIncompatibleException($metadata->issuer, $violations);
        }
    }
}
