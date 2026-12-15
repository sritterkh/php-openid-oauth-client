<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\Grant;

use DateTimeImmutable;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;
use Sritterkh\OAuth\Exception\AccessDeniedException;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\OAuthErrorException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Exception\TransactionException;
use Sritterkh\OAuth\Grant\DeviceAuthorization\DeviceAuthorization;
use Sritterkh\OAuth\Grant\DeviceAuthorization\DeviceAuthorizationFlow;
use Sritterkh\OAuth\Grant\DeviceAuthorization\DevicePollResult;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;
use Sritterkh\OAuth\Tests\Fixtures\TestEnvironment;

#[CoversClass(DeviceAuthorizationFlow::class)]
#[CoversClass(DeviceAuthorization::class)]
#[CoversClass(DevicePollResult::class)]
final class DeviceAuthorizationFlowTest extends TestCase
{
    private const START = [
        'device_code' => 'dc',
        'user_code' => 'WDJB-MJHT',
        'verification_uri' => 'https://op.example/device',
        'verification_uri_complete' => 'https://op.example/device?user_code=WDJB-MJHT',
        'expires_in' => 600,
        'interval' => 5,
    ];

    private TestEnvironment $test;
    private DeviceAuthorizationFlow $flow;

    protected function setUp(): void
    {
        $this->test = new TestEnvironment();
        $configuration = TestClients::configuration(['device_authorization_endpoint' => TestClients::ISSUER . '/device', 'authorization_details_types_supported' => ['account_information']]);
        $this->flow = new DeviceAuthorizationFlow(TestClients::context($this->test, $configuration));
    }

    #[Test]
    public function theUserIsShownACodeAndTheClientPollsUntilApproval(): void
    {
        $this->test->http->queueResponse(200, self::START);
        $authorization = $this->flow->start(['profile'], AuthorizationDetails::of(['type' => 'account_information']));

        self::assertSame('WDJB-MJHT', $authorization->userCode);
        self::assertSame('https://op.example/device?user_code=WDJB-MJHT', $authorization->verificationUriComplete);
        self::assertSame(5, $authorization->interval);
        self::assertSame(['client_id' => TestClients::CLIENT_ID, 'scope' => 'profile', 'authorization_details' => '[{"type":"account_information"}]'], $this->test->http->lastFormParameters());

        $this->test->http->queueResponse(400, ['error' => 'authorization_pending']);
        $this->test->http->queueResponse(400, ['error' => 'slow_down']);
        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer']);

        $waits = [];
        $pending = 0;
        $tokens = $this->flow->await($authorization, static function (int $seconds) use (&$waits): void {
            $waits[] = $seconds;
        }, static function () use (&$pending): void {
            ++$pending;
        });

        self::assertSame('at', $tokens->accessToken);
        self::assertSame([5, 5, 10], $waits, 'slow_down adds five seconds');
        self::assertSame(2, $pending);
        self::assertSame(['grant_type' => DeviceAuthorizationFlow::GRANT_TYPE, 'device_code' => 'dc'], $this->test->http->lastFormParameters());
    }

    #[Test]
    public function singlePollsReportTheState(): void
    {
        $authorization = $this->authorization();
        $this->test->http->queueResponse(400, ['error' => 'authorization_pending']);
        $result = $this->flow->poll($authorization);
        self::assertFalse($result->isCompleted());
        self::assertSame($authorization, $result->authorization);

        $this->test->http->queueResponse(200, ['access_token' => 'at', 'token_type' => 'Bearer']);
        self::assertTrue($this->flow->poll($authorization)->isCompleted());
    }

    #[Test]
    public function deniedRequestsRaiseAccessDenied(): void
    {
        $this->test->http->queueResponse(400, ['error' => 'access_denied']);

        $this->expectException(AccessDeniedException::class);

        $this->flow->poll($this->authorization());
    }

    #[Test]
    public function expiredRequestsRaiseATransactionError(): void
    {
        $this->test->http->queueResponse(400, ['error' => 'expired_token']);
        try {
            $this->flow->poll($this->authorization());
            self::fail('expired_token must raise an exception');
        } catch (TransactionException) {
            self::addToAssertionCount(1);
        }

        $this->test->clock->advance('+601 seconds');
        $this->expectException(TransactionException::class);

        $this->flow->poll($this->authorization(-1));
    }

    #[Test]
    public function otherErrorsAreRaised(): void
    {
        $this->test->http->queueResponse(400, ['error' => 'invalid_scope']);

        $this->expectException(OAuthErrorException::class);

        $this->flow->poll($this->authorization());
    }

    /**
     * @param array<string, mixed> $overrides
     */
    #[Test]
    #[TestWith([['user_code' => null]])]
    #[TestWith([['expires_in' => 0]])]
    #[TestWith([['interval' => 0]])]
    #[TestWith([['verification_uri' => 'http://op.example/device']])]
    public function invalidStartResponsesAreRejected(array $overrides): void
    {
        $this->test->http->queueResponse(200, array_filter($overrides + self::START, static fn(mixed $value): bool => $value !== null));

        $this->expectException(InvalidResponseException::class);

        $this->flow->start();
    }

    #[Test]
    public function aDeviceAuthorizationEndpointIsRequired(): void
    {
        $this->expectException(ProviderIncompatibleException::class);

        new DeviceAuthorizationFlow(TestClients::context($this->test))->start();
    }

    #[Test]
    public function authorizationsRoundTripWithoutLeakingTheDeviceCode(): void
    {
        $authorization = DeviceAuthorization::fromResponse(['interval' => 7] + self::START, new DateTimeImmutable('@1800000000'));

        self::assertEquals($authorization, DeviceAuthorization::fromArray($authorization->toArray()));
        self::assertSame(12, $authorization->slowedDown()->interval);
        self::assertSame('***', $authorization->__debugInfo()['device_code']);
        self::assertNull(DeviceAuthorization::fromResponse(['verification_uri_complete' => ''] + self::START, new DateTimeImmutable())->verificationUriComplete);
        self::assertSame(DeviceAuthorization::DEFAULT_INTERVAL, DeviceAuthorization::fromResponse(array_diff_key(self::START, ['interval' => true]), new DateTimeImmutable())->interval);

        $this->expectException(InvalidArgumentException::class);
        DeviceAuthorization::fromArray(['device_code' => 'dc']);
    }

    private function authorization(int $expiresIn = 600): DeviceAuthorization
    {
        return new DeviceAuthorization('dc', 'WDJB-MJHT', 'https://op.example/device', null, $this->test->clock->now()->modify(\sprintf('%+d seconds', $expiresIn)));
    }
}
