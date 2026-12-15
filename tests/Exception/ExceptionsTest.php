<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Exception;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Sritterkh\OAuth\Exception\AbstractOAuthException;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\IssuerMismatchException;
use Sritterkh\OAuth\Exception\MetadataException;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Exception\TransactionException;
use Sritterkh\OAuth\Exception\TransportException;
use Sritterkh\OAuth\Profile\Violation;

#[CoversClass(AbstractOAuthException::class)]
#[CoversClass(ConfigurationException::class)]
#[CoversClass(InvalidResponseException::class)]
#[CoversClass(IssuerMismatchException::class)]
#[CoversClass(MetadataException::class)]
#[CoversClass(ProfileViolationException::class)]
#[CoversClass(ProviderIncompatibleException::class)]
#[CoversClass(TransactionException::class)]
#[CoversClass(TransportException::class)]
final class ExceptionsTest extends TestCase
{
    #[Test]
    public function configurationErrorsAreNotUserFacing(): void
    {
        $exception = ConfigurationException::invalid('Missing client ID.', ['client' => 'frontend']);

        self::assertSame(ErrorCode::ConfigurationInvalid, $exception->errorCode());
        self::assertFalse($exception->isUserFacing());
        self::assertSame(['error_code' => 'configuration.invalid', 'client' => 'frontend'], $exception->context());
        self::assertStringNotContainsString('client ID', $exception->publicMessage());
    }

    #[Test]
    public function profileViolationsListEveryViolation(): void
    {
        $exception = new ProfileViolationException([
            new Violation('baseline', 'PKCE must not be disabled.'),
            new Violation('oauth21', 'Only S256 is allowed.', 'pkce_methods'),
        ]);

        self::assertSame(ErrorCode::ProfileViolation, $exception->errorCode());
        self::assertCount(2, $exception->violations);
        self::assertStringContainsString('[baseline] PKCE must not be disabled.', $exception->getMessage());
        self::assertStringContainsString('[oauth21] pkce_methods: Only S256 is allowed.', $exception->getMessage());
    }

    #[Test]
    public function providerIncompatibilitiesNameTheIssuer(): void
    {
        $exception = new ProviderIncompatibleException('https://op.example', [new Violation('baseline', 'No S256 support.')]);

        self::assertSame(ErrorCode::ProviderIncompatible, $exception->errorCode());
        self::assertSame('https://op.example', $exception->context()['issuer']);
        self::assertStringContainsString('"https://op.example"', $exception->getMessage());
    }

    #[Test]
    public function issuerMismatchesDescribeMissingAndWrongIssuers(): void
    {
        $missing = IssuerMismatchException::create('https://op.example', null, 'authorization response');
        $wrong = IssuerMismatchException::create('https://op.example', 'https://evil.example', 'authorization response');

        self::assertStringContainsString('does not contain the required issuer', $missing->getMessage());
        self::assertStringContainsString('"https://evil.example"', $wrong->getMessage());
        self::assertSame(ErrorCode::IssuerMismatch, $wrong->errorCode());
        self::assertFalse($wrong->isUserFacing());
    }

    #[Test]
    public function transactionErrorsAreUserFacing(): void
    {
        self::assertSame(ErrorCode::TransactionNotFound, TransactionException::notFound()->errorCode());
        self::assertSame(ErrorCode::TransactionExpired, TransactionException::expired()->errorCode());
        self::assertTrue(TransactionException::expired()->isUserFacing());
        self::assertStringContainsString('start the sign-in again', TransactionException::expired()->publicMessage());
    }

    #[Test]
    public function transportErrorsKeepThePreviousException(): void
    {
        $previous = new RuntimeException('timeout');
        $failed = TransportException::requestFailed('token endpoint', $previous);
        $unexpected = TransportException::unexpectedResponse('token endpoint', 502, 'Bad Gateway');

        self::assertSame($previous, $failed->getPrevious());
        self::assertSame(ErrorCode::TransportFailure, $failed->errorCode());
        self::assertSame(ErrorCode::UnexpectedResponse, $unexpected->errorCode());
        self::assertSame(502, $unexpected->context()['http_status']);
    }

    #[Test]
    public function otherFactoriesSetTheirErrorCodes(): void
    {
        self::assertSame(ErrorCode::MetadataInvalid, MetadataException::invalid('x')->errorCode());
        self::assertSame(ErrorCode::InvalidResponse, InvalidResponseException::create('x', ['a' => 1])->errorCode());
    }
}
