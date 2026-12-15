<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Registration;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Metadata\StaticMetadataResolver;
use Sritterkh\OAuth\Registration\ClientRegistration;
use Sritterkh\OAuth\Registration\RegisteredClient;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

#[CoversClass(ClientRegistration::class)]
#[CoversClass(RegisteredClient::class)]
final class ClientRegistrationTest extends TestCase
{
    private TestEnvironment $test;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
    }

    #[Test]
    public function clientsAreRegisteredWithAnInitialAccessToken(): void
    {
        $this->test->http->queueResponse(201, [
            'client_id' => 'new-client',
            'client_secret' => 'new-secret',
            'client_secret_expires_at' => 1_900_000_000,
            'registration_access_token' => 'rat',
            'redirect_uris' => ['https://rp.example/callback'],
            'client_name' => 'Website',
        ]);

        $client = $this->registration()->register(['client_name' => 'Website', 'redirect_uris' => ['https://rp.example/callback']], 'initial-token');

        self::assertSame('new-client', $client->clientId);
        self::assertSame('new-secret', $client->clientSecret);
        self::assertSame(1_900_000_000, $client->clientSecretExpiresAt?->getTimestamp());
        self::assertSame('Website', $client->metadata('client_name'));
        self::assertArrayNotHasKey('registration_access_token', $client->metadata);
        self::assertArrayNotHasKey('client_secret', $client->metadata);

        $request = $this->test->http->lastRequest();
        self::assertSame('POST', $request->getMethod());
        self::assertSame(TestClients::ISSUER . '/register', (string) $request->getUri());
        self::assertSame('Bearer initial-token', $request->getHeaderLine('Authorization'));
        self::assertSame('application/json', $request->getHeaderLine('Content-Type'));
        self::assertSame('{"client_name":"Website","redirect_uris":["https://rp.example/callback"]}', (string) $request->getBody());

        self::assertEquals($client, RegisteredClient::fromArray($client->toArray()));
        self::assertStringNotContainsString('new-secret', print_r($client, true));
    }

    #[Test]
    public function publicClientsHaveNoSecretAndNoExpiry(): void
    {
        $this->test->http->queueResponse(201, ['client_id' => 'spa', 'client_secret_expires_at' => 0]);

        $client = $this->registration()->register(['token_endpoint_auth_method' => 'none']);

        self::assertNull($client->clientSecret);
        self::assertNull($client->clientSecretExpiresAt);
        self::assertFalse($this->test->http->lastRequest()->hasHeader('Authorization'));
    }

    #[Test]
    public function replacedRedirectUrisAreRejected(): void
    {
        $this->test->http->queueResponse(201, ['client_id' => 'c', 'redirect_uris' => ['https://attacker.example/callback']]);

        $this->expectException(InvalidResponseException::class);

        $this->registration()->register(['redirect_uris' => ['https://rp.example/callback']]);
    }

    /**
     * @param array<string, mixed> $response
     */
    #[Test]
    #[TestWith([['client_secret' => 's']])]
    #[TestWith([['client_id' => '']])]
    #[TestWith([['client_id' => 'c', 'client_secret' => '', 'client_secret_expires_at' => 0]])]
    #[TestWith([['client_id' => 'c', 'client_secret' => 's']])]
    public function invalidResponsesAreRejected(array $response): void
    {
        $this->expectException(InvalidResponseException::class);

        RegisteredClient::fromResponse($response);
    }

    #[Test]
    #[TestWith([null])]
    #[TestWith(['http://op.example/register'])]
    public function aSecureRegistrationEndpointIsRequired(?string $endpoint): void
    {
        $registration = ClientRegistration::withMetadata(new StaticMetadataResolver(AuthorizationServerMetadata::fromArray(TestClients::metadataArray(['registration_endpoint' => $endpoint]))), $this->test->environment);

        $this->expectException(ProviderIncompatibleException::class);

        $registration->register([]);
    }

    #[Test]
    public function serialisedClientsAreValidated(): void
    {
        $this->expectException(InvalidArgumentException::class);

        RegisteredClient::fromArray(['client_id' => 'c']);
    }

    #[Test]
    public function registrationDiscoversTheServer(): void
    {
        $this->test->http->queueResponse(200, TestClients::metadataArray(['registration_endpoint' => TestClients::ISSUER . '/register']));
        $this->test->http->queueResponse(201, ['client_id' => 'discovered']);

        self::assertSame('discovered', ClientRegistration::forIssuer(TestClients::ISSUER, $this->test->environment)->register([])->clientId);
    }

    private function registration(): ClientRegistration
    {
        return ClientRegistration::withMetadata(
            new StaticMetadataResolver(AuthorizationServerMetadata::fromArray(TestClients::metadataArray(['registration_endpoint' => TestClients::ISSUER . '/register']))),
            $this->test->environment,
        );
    }
}
