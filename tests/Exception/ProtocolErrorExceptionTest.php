<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Exception;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\Exception\AbstractOAuthException;
use Sritterkh\OAuth\Exception\AccessDeniedException;
use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Exception\InteractionRequiredException;
use Sritterkh\OAuth\Exception\InvalidClientException;
use Sritterkh\OAuth\Exception\InvalidGrantException;
use Sritterkh\OAuth\Exception\OAuthErrorException;
use Sritterkh\OAuth\Exception\ProtocolErrorException;

#[CoversClass(ProtocolErrorException::class)]
#[CoversClass(AbstractOAuthException::class)]
#[CoversClass(AccessDeniedException::class)]
#[CoversClass(InteractionRequiredException::class)]
final class ProtocolErrorExceptionTest extends TestCase
{
    /**
     * @return iterable<string, array{string, class-string<ProtocolErrorException>, ErrorCode, bool}>
     */
    public static function errors(): iterable
    {
        yield 'access_denied' => ['access_denied', AccessDeniedException::class, ErrorCode::AccessDenied, true];
        yield 'login_required' => ['login_required', InteractionRequiredException::class, ErrorCode::InteractionRequired, true];
        yield 'consent_required' => ['consent_required', InteractionRequiredException::class, ErrorCode::InteractionRequired, true];
        yield 'interaction_required' => ['interaction_required', InteractionRequiredException::class, ErrorCode::InteractionRequired, true];
        yield 'account_selection_required' => ['account_selection_required', InteractionRequiredException::class, ErrorCode::InteractionRequired, true];
        yield 'invalid_grant' => ['invalid_grant', InvalidGrantException::class, ErrorCode::InvalidGrant, false];
        yield 'invalid_client' => ['invalid_client', InvalidClientException::class, ErrorCode::InvalidClient, false];
        yield 'unauthorized_client' => ['unauthorized_client', InvalidClientException::class, ErrorCode::InvalidClient, false];
        yield 'invalid_scope' => ['invalid_scope', OAuthErrorException::class, ErrorCode::ProtocolError, false];
    }

    /**
     * @param class-string<ProtocolErrorException> $class
     */
    #[Test]
    #[DataProvider('errors')]
    public function itMapsErrorCodesToSpecificExceptions(string $error, string $class, ErrorCode $code, bool $userFacing): void
    {
        $exception = ProtocolErrorException::fromErrorResponse(['error' => $error], 'token endpoint');

        self::assertInstanceOf($class, $exception);
        self::assertSame($code, $exception->errorCode());
        self::assertSame($userFacing, $exception->isUserFacing());
        self::assertNotSame('', $exception->publicMessage());
    }

    #[Test]
    public function itKeepsDescriptionAndUriAndExposesThemForLogging(): void
    {
        $exception = ProtocolErrorException::fromErrorResponse(
            ['error' => 'invalid_grant', 'error_description' => 'Code expired', 'error_uri' => 'https://op.example/errors/1'],
            'token endpoint',
        );

        self::assertSame('invalid_grant', $exception->error);
        self::assertSame('Code expired', $exception->errorDescription);
        self::assertSame('https://op.example/errors/1', $exception->errorUri);
        self::assertSame('The token endpoint returned the error "invalid_grant": Code expired.', $exception->getMessage());
        self::assertSame([
            'error_code' => 'protocol.invalid_grant',
            'oauth_error' => 'invalid_grant',
            'oauth_error_description' => 'Code expired',
            'oauth_error_uri' => 'https://op.example/errors/1',
            'endpoint' => 'token endpoint',
        ], $exception->context());
    }

    #[Test]
    public function remoteTextIsSanitizedBeforeLogging(): void
    {
        $exception = ProtocolErrorException::fromErrorResponse(
            ['error' => 'server_error', 'error_description' => "line1\nline2\x1B[31m" . str_repeat('x', 600)],
            'authorization endpoint',
        );

        self::assertStringStartsWith('line1line2[31m', (string) $exception->errorDescription);
        self::assertSame(500, mb_strlen((string) $exception->errorDescription));
    }

    #[Test]
    public function missingOrInvalidErrorCodesBecomeInvalidResponse(): void
    {
        self::assertSame('invalid_response', ProtocolErrorException::fromErrorResponse([], 'token endpoint')->error);
        self::assertSame('invalid_response', ProtocolErrorException::fromErrorResponse(['error' => ''], 'token endpoint')->error);
        self::assertNull(ProtocolErrorException::fromErrorResponse(['error' => 'x', 'error_description' => 5], 'token endpoint')->errorDescription);
    }

    #[Test]
    public function nonUserFacingErrorsUseAGenericPublicMessage(): void
    {
        $exception = ProtocolErrorException::fromErrorResponse(['error' => 'invalid_client', 'error_description' => 'secret wrong'], 'token endpoint');

        self::assertStringNotContainsString('secret', $exception->publicMessage());
    }
}
