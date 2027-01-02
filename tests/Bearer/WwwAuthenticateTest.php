<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Bearer;

use Nyholm\Psr7\Response;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Bearer\BearerError;
use Sritterkh\OAuth\Bearer\Challenge;
use Sritterkh\OAuth\Bearer\WwwAuthenticate;

#[CoversClass(WwwAuthenticate::class)]
#[CoversClass(Challenge::class)]
#[CoversClass(BearerError::class)]
final class WwwAuthenticateTest extends TestCase
{
    /**
     * RFC 6750, section 3.
     */
    #[Test]
    public function itParsesTheRfc6750Example(): void
    {
        $challenges = WwwAuthenticate::parse('Bearer realm="example", error="invalid_token", error_description="The access token expired"');

        self::assertCount(1, $challenges);
        self::assertTrue($challenges[0]->is('bearer'));
        self::assertSame(['realm' => 'example', 'error' => 'invalid_token', 'error_description' => 'The access token expired'], $challenges[0]->parameters);
        self::assertSame('invalid_token', $challenges[0]->parameter('ERROR'));
        self::assertNull($challenges[0]->token68);
    }

    #[Test]
    public function itParsesSeveralChallengesTokenValuesAndToken68(): void
    {
        $challenges = WwwAuthenticate::parse('Negotiate a87421000492aa874209af8bc028==, Basic realm="api", charset=UTF-8, DPoP algs="ES256 PS256" , Bearer error=insufficient_scope');

        self::assertSame(['Negotiate', 'Basic', 'DPoP', 'Bearer'], \array_map(static fn(Challenge $c): string => $c->scheme, $challenges));
        self::assertSame('a87421000492aa874209af8bc028==', $challenges[0]->token68);
        self::assertSame(['realm' => 'api', 'charset' => 'UTF-8'], $challenges[1]->parameters);
        self::assertSame('ES256 PS256', $challenges[2]->parameter('algs'));
        self::assertSame('insufficient_scope', $challenges[3]->parameter('error'));
    }

    #[Test]
    public function itUnescapesQuotedStrings(): void
    {
        $challenges = WwwAuthenticate::parse('Bearer error_description="a \"quoted\" \\\\ value, with comma"');

        self::assertSame('a "quoted" \\ value, with comma', $challenges[0]->parameter('error_description'));
    }

    #[Test]
    public function schemesWithoutParametersAndMalformedInputAreHandled(): void
    {
        self::assertSame([], WwwAuthenticate::parse(''));
        self::assertSame('Bearer', WwwAuthenticate::parse('Bearer')[0]->scheme);
        self::assertCount(1, WwwAuthenticate::parse('Bearer error="unterminated'));
        self::assertSame([], WwwAuthenticate::parse('"invalid'));
    }

    #[Test]
    public function multipleHeaderLinesAreCombined(): void
    {
        $response = new Response(401)->withAddedHeader('WWW-Authenticate', 'Basic realm="x"')->withAddedHeader('WWW-Authenticate', 'Bearer error="invalid_token"');

        self::assertCount(2, WwwAuthenticate::fromResponse($response));
    }

    #[Test]
    public function bearerErrorsExposeTheChallengeParameters(): void
    {
        $response = new Response(403, ['WWW-Authenticate' => 'Basic realm="x", Bearer realm="api", error="insufficient_user_authentication", error_description="More auth needed", scope="read  write", acr_values="phr", max_age=300']);

        $error = BearerError::fromResponse($response);

        self::assertNotNull($error);
        self::assertSame('insufficient_user_authentication', $error->error);
        self::assertSame('More auth needed', $error->description());
        self::assertSame('api', $error->realm());
        self::assertSame(['read', 'write'], $error->scopes());
        self::assertSame('phr', $error->parameter('acr_values'));
        self::assertSame('300', $error->parameter('MAX_AGE'));
        self::assertNull(BearerError::fromResponse(new Response(401, ['WWW-Authenticate' => 'Basic realm="x"'])));
        self::assertNull(BearerError::fromResponse(new Response(500)));
        self::assertSame([], new BearerError(null, [])->scopes());
    }

    #[Test]
    public function stepUpChallengesAreRecognised(): void
    {
        $response = new \Nyholm\Psr7\Response(401, ['WWW-Authenticate' => 'Bearer error="insufficient_user_authentication", error_description="A different authentication level is required", acr_values="phr phrh", max_age="300"']);
        $error = BearerError::fromResponse($response);

        self::assertNotNull($error);
        self::assertTrue($error->isInsufficientUserAuthentication());
        self::assertSame(['phr', 'phrh'], $error->acrValues());
        self::assertSame(300, $error->maxAge());

        $plain = new BearerError('invalid_token', ['max_age' => 'soon']);
        self::assertFalse($plain->isInsufficientUserAuthentication());
        self::assertSame([], $plain->acrValues());
        self::assertNull($plain->maxAge());
    }
}
