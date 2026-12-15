<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Http;

use Nyholm\Psr7\Request;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Exception\InvalidGrantException;
use Sritterkh\OAuth\Exception\TransportException;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Http\JsonResponse;
use Sritterkh\OAuth\Http\Transport;
use Sritterkh\OAuth\Tests\Fixtures\NetworkException;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

#[CoversClass(Transport::class)]
#[CoversClass(FormRequest::class)]
#[CoversClass(JsonResponse::class)]
final class TransportTest extends TestCase
{
    private TestEnvironment $test;
    private Transport $transport;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
        $this->transport = new Transport($this->test->environment);
    }

    #[Test]
    public function itPostsFormEncodedParametersWithHeaders(): void
    {
        $this->test->http->queueResponse(200, ['access_token' => 'at']);

        $response = $this->transport->postForm(
            new FormRequest('https://op.example/token', ['grant_type' => 'authorization_code'])
                ->withParameter('redirect_uri', 'https://rp.example/cb?a=1&b=2')
                ->withParameters(['scope' => 'openid profile'])
                ->withHeader('Authorization', 'Basic abc'),
            'token endpoint',
        );

        $request = $this->test->http->lastRequest();
        self::assertSame('POST', $request->getMethod());
        self::assertSame('https://op.example/token', (string) $request->getUri());
        self::assertSame('application/x-www-form-urlencoded', $request->getHeaderLine('Content-Type'));
        self::assertSame('application/json', $request->getHeaderLine('Accept'));
        self::assertSame('Basic abc', $request->getHeaderLine('Authorization'));
        self::assertSame('grant_type=authorization_code&redirect_uri=https%3A%2F%2Frp.example%2Fcb%3Fa%3D1%26b%3D2&scope=openid+profile', (string) $request->getBody());
        self::assertSame('at', $response->string('access_token'));
        self::assertNull($response->string('missing'));
    }

    #[Test]
    public function formRequestsCanBeRedirectedToAnotherUri(): void
    {
        self::assertSame('https://mtls.op.example/token', new FormRequest('https://op.example/token', [])->withUri('https://mtls.op.example/token')->uri);
    }

    #[Test]
    public function itGetsJson(): void
    {
        $this->test->http->queueResponse(200, ['issuer' => 'https://op.example']);

        $response = $this->transport->getJson('https://op.example/.well-known/openid-configuration', 'discovery endpoint');

        self::assertSame('GET', $this->test->http->lastRequest()->getMethod());
        self::assertSame(['issuer' => 'https://op.example'], $response->data);
        self::assertSame(200, $response->response->getStatusCode());
    }

    #[Test]
    public function oauthErrorResponsesBecomeProtocolErrors(): void
    {
        $this->test->http->queueResponse(400, ['error' => 'invalid_grant', 'error_description' => 'expired']);

        $this->expectException(InvalidGrantException::class);

        $this->transport->postForm(new FormRequest('https://op.example/token', []), 'token endpoint');
    }

    #[Test]
    #[TestWith([500, '{"error":"server_error"}'])]
    #[TestWith([400, '<html>Bad request</html>'])]
    #[TestWith([400, '{"message":"no OAuth error"}'])]
    #[TestWith([200, '<html>OK</html>'])]
    #[TestWith([200, '["a"]'])]
    #[TestWith([200, '"string"'])]
    #[TestWith([302, ''])]
    public function otherResponsesAreTransportErrors(int $status, string $body): void
    {
        $this->test->http->queueResponse($status, $body);

        $this->expectException(TransportException::class);

        $this->transport->postForm(new FormRequest('https://op.example/token', []), 'token endpoint');
    }

    #[Test]
    public function emptyJsonObjectsAreAccepted(): void
    {
        $this->test->http->queueResponse(200, '{}');

        self::assertSame([], $this->transport->getJson('https://op.example/x', 'endpoint')->data);
    }

    #[Test]
    public function oversizedResponsesAreRejected(): void
    {
        $this->test->http->queueResponse(200, '{"a":"' . str_repeat('x', Transport::MAX_RESPONSE_SIZE) . '"}');

        $this->expectException(TransportException::class);
        $this->expectExceptionMessage('too large');

        $this->transport->getJson('https://op.example/x', 'endpoint');
    }

    #[Test]
    public function networkErrorsAreWrapped(): void
    {
        $this->test->http->queueException(new NetworkException(new Request('GET', 'https://op.example')));

        $this->expectException(TransportException::class);
        $this->expectExceptionMessage('Connection refused');

        $this->transport->getJson('https://op.example/x', 'endpoint');
    }

    #[Test]
    public function successfulResponsesWithoutBodyCanBeAsserted(): void
    {
        $this->transport->assertSuccessful(new Response(200), 'revocation endpoint');
        $this->transport->assertSuccessful(new Response(204), 'revocation endpoint');

        $this->expectException(TransportException::class);

        $this->transport->assertSuccessful(new Response(503), 'revocation endpoint');
    }

    #[Test]
    public function errorResponsesCanBeAsserted(): void
    {
        $this->expectException(InvalidGrantException::class);

        $this->transport->assertSuccessful(new Response(400, [], '{"error":"invalid_grant"}'), 'revocation endpoint');
    }
}
