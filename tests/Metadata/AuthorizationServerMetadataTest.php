<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Metadata;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Exception\MetadataException;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;

#[CoversClass(AuthorizationServerMetadata::class)]
final class AuthorizationServerMetadataTest extends TestCase
{
    /**
     * The example of RFC 8414, section 3.2, extended by later registrations.
     *
     * @return array<string, mixed>
     */
    public static function document(): array
    {
        return [
            'issuer' => 'https://server.example.com',
            'authorization_endpoint' => 'https://server.example.com/authorize',
            'token_endpoint' => 'https://server.example.com/token',
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'private_key_jwt'],
            'token_endpoint_auth_signing_alg_values_supported' => ['RS256', 'ES256'],
            'userinfo_endpoint' => 'https://server.example.com/userinfo',
            'jwks_uri' => 'https://server.example.com/jwks.json',
            'registration_endpoint' => 'https://server.example.com/register',
            'scopes_supported' => ['openid', 'profile', 'email', 'address', 'phone', 'offline_access'],
            'response_types_supported' => ['code', 'code token'],
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'revocation_endpoint' => 'https://server.example.com/revoke',
            'introspection_endpoint' => 'https://server.example.com/introspect',
            'device_authorization_endpoint' => 'https://server.example.com/device',
            'pushed_authorization_request_endpoint' => 'https://server.example.com/par',
            'require_pushed_authorization_requests' => true,
            'code_challenge_methods_supported' => ['S256'],
            'authorization_response_iss_parameter_supported' => true,
            'dpop_signing_alg_values_supported' => ['ES256'],
            'mtls_endpoint_aliases' => ['token_endpoint' => 'https://mtls.server.example.com/token'],
            'service_documentation' => 'https://server.example.com/docs',
        ];
    }

    #[Test]
    public function itExposesAllModelledMembers(): void
    {
        $metadata = AuthorizationServerMetadata::fromArray(self::document(), 'https://server.example.com');

        self::assertSame('https://server.example.com', $metadata->issuer);
        self::assertSame('https://server.example.com/authorize', $metadata->authorizationEndpoint());
        self::assertSame('https://server.example.com/token', $metadata->tokenEndpoint());
        self::assertSame('https://server.example.com/jwks.json', $metadata->jwksUri());
        self::assertSame('https://server.example.com/register', $metadata->registrationEndpoint());
        self::assertSame('https://server.example.com/revoke', $metadata->revocationEndpoint());
        self::assertSame('https://server.example.com/introspect', $metadata->introspectionEndpoint());
        self::assertSame('https://server.example.com/device', $metadata->deviceAuthorizationEndpoint());
        self::assertSame('https://server.example.com/par', $metadata->pushedAuthorizationRequestEndpoint());
        self::assertContains('offline_access', $metadata->scopesSupported() ?? []);
        self::assertSame(['code', 'code token'], $metadata->responseTypesSupported());
        self::assertSame(['authorization_code', 'refresh_token'], $metadata->grantTypesSupported());
        self::assertSame(['client_secret_basic', 'private_key_jwt'], $metadata->tokenEndpointAuthMethodsSupported());
        self::assertSame(['RS256', 'ES256'], $metadata->tokenEndpointAuthSigningAlgValuesSupported());
        self::assertSame(['S256'], $metadata->codeChallengeMethodsSupported());
        self::assertTrue($metadata->authorizationResponseIssParameterSupported());
        self::assertTrue($metadata->requirePushedAuthorizationRequests());
        self::assertSame(['ES256'], $metadata->dpopSigningAlgValuesSupported());
        self::assertSame(['token_endpoint' => 'https://mtls.server.example.com/token'], $metadata->mtlsEndpointAliases());
        self::assertSame('https://server.example.com/docs', $metadata->get('service_documentation'));
        self::assertSame(self::document(), $metadata->toArray());
    }

    #[Test]
    public function absentMembersHaveSpecifiedDefaults(): void
    {
        $metadata = AuthorizationServerMetadata::fromArray(['issuer' => 'https://server.example.com']);

        self::assertNull($metadata->authorizationEndpoint());
        self::assertNull($metadata->codeChallengeMethodsSupported());
        self::assertSame(['client_secret_basic'], $metadata->tokenEndpointAuthMethodsSupported());
        self::assertFalse($metadata->authorizationResponseIssParameterSupported());
        self::assertFalse($metadata->requirePushedAuthorizationRequests());
        self::assertSame([], $metadata->mtlsEndpointAliases());
        self::assertNull($metadata->get('unknown'));
    }

    #[Test]
    public function theIssuerMustMatchExactly(): void
    {
        $this->expectException(MetadataException::class);
        $this->expectExceptionMessage('does not match the expected issuer "https://server.example.com/"');

        AuthorizationServerMetadata::fromArray(self::document(), 'https://server.example.com/');
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function invalidDocuments(): iterable
    {
        $document = self::document();

        yield 'missing issuer' => [['token_endpoint' => 'https://server.example.com/token']];
        yield 'relative issuer' => [['issuer' => '/issuer']];
        yield 'issuer with query' => [['issuer' => 'https://server.example.com?tenant=1']];
        yield 'issuer with fragment' => [['issuer' => 'https://server.example.com#x']];
        yield 'relative endpoint' => [['token_endpoint' => '/token'] + $document];
        yield 'endpoint not a string' => [['token_endpoint' => ['https://server.example.com/token']] + $document];
        yield 'list not an array' => [['code_challenge_methods_supported' => 'S256'] + $document];
        yield 'list with non-strings' => [['scopes_supported' => ['openid', 1]] + $document];
        yield 'list as object' => [['grant_types_supported' => ['a' => 'authorization_code']] + $document];
        yield 'boolean as string' => [['authorization_response_iss_parameter_supported' => 'true'] + $document];
        yield 'mtls alias not a URL' => [['mtls_endpoint_aliases' => ['token_endpoint' => 'token']] + $document];
        yield 'mtls aliases not an object' => [['mtls_endpoint_aliases' => 'x'] + $document];
    }

    /**
     * @param array<string, mixed> $document
     */
    #[Test]
    #[DataProvider('invalidDocuments')]
    public function invalidDocumentsAreRejected(array $document): void
    {
        $this->expectException(MetadataException::class);

        AuthorizationServerMetadata::fromArray($document);
    }
}
