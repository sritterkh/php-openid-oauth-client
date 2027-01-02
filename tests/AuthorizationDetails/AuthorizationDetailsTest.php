<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Tests\AuthorizationDetails;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Sritterkh\OAuth\AuthorizationDetails\AuthorizationDetails;
use Sritterkh\OAuth\Exception\InvalidResponseException;
use Sritterkh\OAuth\Exception\ProviderIncompatibleException;
use Sritterkh\OAuth\Metadata\AuthorizationServerMetadata;
use Sritterkh\OAuth\Tests\Fixtures\TestClients;

#[CoversClass(AuthorizationDetails::class)]
final class AuthorizationDetailsTest extends TestCase
{
    #[Test]
    public function detailsAreSerialisedAndQueried(): void
    {
        $details = AuthorizationDetails::of(
            ['type' => 'payment_initiation', 'instructedAmount' => ['currency' => 'EUR', 'amount' => '45.00']],
            ['type' => 'account_information', 'actions' => ['read']],
            ['type' => 'payment_initiation', 'locations' => ['https://bank.example/payments']],
        );

        self::assertSame(['payment_initiation', 'account_information'], $details->types());
        self::assertCount(2, $details->ofType('payment_initiation'));
        self::assertSame('[{"type":"payment_initiation","instructedAmount":{"currency":"EUR","amount":"45.00"}},{"type":"account_information","actions":["read"]},{"type":"payment_initiation","locations":["https://bank.example/payments"]}]', $details->toJson());
        self::assertEquals($details, AuthorizationDetails::fromResponse(json_decode($details->toJson(), true)));
        self::assertEquals($details, AuthorizationDetails::fromResponse($details->toJson()));
        self::assertNull(AuthorizationDetails::fromResponse(null));
    }

    /**
     * @param list<array<string, mixed>> $details
     */
    #[Test]
    #[TestWith([[]])]
    #[TestWith([[['actions' => ['read']]]])]
    #[TestWith([[['type' => '']]])]
    public function detailsNeedATypeWhenCreated(array $details): void
    {
        $this->expectException(InvalidArgumentException::class);

        AuthorizationDetails::of(...\array_map(static fn(array $detail): array => $detail, $details));
    }

    #[Test]
    #[TestWith(['not json'])]
    #[TestWith([['type' => 'x']])]
    #[TestWith([[]])]
    #[TestWith([[['actions' => []]]])]
    #[TestWith([['a', 'b']])]
    public function malformedResponsesAreRejected(mixed $value): void
    {
        $this->expectException(InvalidResponseException::class);

        AuthorizationDetails::fromResponse($value);
    }

    #[Test]
    public function typesMustBeSupportedIfTheServerListsThem(): void
    {
        $details = AuthorizationDetails::of(['type' => 'payment_initiation']);
        $details->assertSupportedBy(AuthorizationServerMetadata::fromArray(TestClients::metadataArray()));
        $details->assertSupportedBy(AuthorizationServerMetadata::fromArray(TestClients::metadataArray(['authorization_details_types_supported' => ['payment_initiation']])));

        $this->expectException(ProviderIncompatibleException::class);
        $this->expectExceptionMessage('payment_initiation');

        $details->assertSupportedBy(AuthorizationServerMetadata::fromArray(TestClients::metadataArray(['authorization_details_types_supported' => ['account_information']])));
    }
}
