<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Grant;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Grant\TokenExchange\TokenExchangeGrant;
use Sritterkh\OAuth\Grant\TokenExchange\TokenExchangeRequest;
use Sritterkh\OAuth\Grant\TokenExchange\TokenExchangeResult;
use Sritterkh\OAuth\Grant\TokenExchange\TokenType;
use Sritterkh\OAuth\Http\FormRequest;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

#[CoversClass(TokenExchangeGrant::class)]
#[CoversClass(TokenExchangeRequest::class)]
#[CoversClass(TokenExchangeResult::class)]
#[CoversClass(FormRequest::class)]
final class TokenExchangeGrantTest extends TestCase
{
    #[Test]
    public function tokensAreExchangedWithRepeatedAudiencesAndResources(): void
    {
        $test = new TestEnvironment();
        $test->http->queueResponse(200, ['access_token' => 'downstream', 'issued_token_type' => TokenType::ACCESS_TOKEN, 'token_type' => 'Bearer', 'expires_in' => 60]);

        $result = new TokenExchangeGrant(TestClients::context($test))->exchange(
            TokenExchangeRequest::forSubject('user-token')
                ->withActor('service-token', TokenType::JWT)
                ->withRequestedTokenType(TokenType::ACCESS_TOKEN)
                ->withAudience('orders', 'billing')
                ->withResource('https://api.example/orders')
                ->withScopes('orders:read'),
        );

        self::assertSame('downstream', $result->token());
        self::assertSame(TokenType::ACCESS_TOKEN, $result->issuedTokenType);
        self::assertSame(['orders:read'], $result->tokens->scopes);
        $body = (string) $test->http->lastRequest()->getBody();
        self::assertStringContainsString('grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange', $body);
        self::assertStringContainsString('subject_token=user-token&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token', $body);
        self::assertStringContainsString('actor_token=service-token&actor_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt', $body);
        self::assertStringContainsString('&resource=https%3A%2F%2Fapi.example%2Forders&audience=orders&audience=billing', $body);
        self::assertStringStartsWith('Basic ', $test->http->lastRequest()->getHeaderLine('Authorization'));
    }

    #[Test]
    public function theIssuedTokenTypeIsRequired(): void
    {
        $test = new TestEnvironment();
        $test->http->queueResponse(200, ['access_token' => 'x', 'token_type' => 'N_A']);

        $this->expectException(InvalidResponseException::class);

        new TokenExchangeGrant(TestClients::context($test))->exchange(TokenExchangeRequest::forSubject('t'));
    }

    #[Test]
    public function requestsAreValidatedAndNeverLeakTokens(): void
    {
        $request = TokenExchangeRequest::forSubject('secret-subject')->withActor('secret-actor')->withAuthorizationDetails(AuthorizationDetails::of(['type' => 'a']));

        self::assertSame('[{"type":"a"}]', $request->parameters()['authorization_details']);
        self::assertSame([], $request->repeatedParameters());
        self::assertStringNotContainsString('secret', print_r($request, true));

        $this->expectException(InvalidArgumentException::class);
        $request->withResource('not a uri');
    }

    #[Test]
    public function emptySubjectsAreRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);

        TokenExchangeRequest::forSubject('');
    }

    #[Test]
    public function formRequestsEncodeRepeatedParameters(): void
    {
        $request = new FormRequest('https://op.example/token', ['a' => '1 2'])
            ->withRepeatedParameter('resource', ['https://a.example', 'https://b.example'])
            ->withHeader('X-Test', 'yes')
            ->withParameter('b', '3')
            ->withUri('https://op.example/other');

        self::assertSame('a=1+2&b=3&resource=https%3A%2F%2Fa.example&resource=https%3A%2F%2Fb.example', $request->body());
        self::assertSame('https://op.example/other', $request->uri);
        self::assertSame(['X-Test' => 'yes'], $request->headers);
        self::assertSame('resource=x', new FormRequest('u', [], [], ['resource' => ['x']])->body());
    }
}
