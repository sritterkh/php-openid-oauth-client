<?php

declare(strict_types=1);

namespace Authwerk\OAuth\Tests\Grant;

use Authwerk\OAuth\Exception\TransactionException;
use Authwerk\OAuth\Grant\AuthorizationCode\ArrayTransactionStore;
use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationRequest;
use Authwerk\OAuth\Grant\AuthorizationCode\AuthorizationTransaction;
use Authwerk\OAuth\Grant\AuthorizationCode\InMemoryTransactionStore;
use Authwerk\OAuth\Tests\Fixtures\FrozenClock;
use DateTimeImmutable;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;

#[CoversClass(AuthorizationTransaction::class)]
#[CoversClass(InMemoryTransactionStore::class)]
#[CoversClass(ArrayTransactionStore::class)]
#[CoversClass(AuthorizationRequest::class)]
final class TransactionTest extends TestCase
{
    #[Test]
    public function transactionsRoundTripThroughArrays(): void
    {
        $transaction = self::transaction('state-1', ['pkce_verifier' => 'v', 'max_age' => 300]);
        $decoded = json_decode((string) json_encode($transaction->toArray()), true);
        self::assertIsArray($decoded);
        $restored = AuthorizationTransaction::fromArray($decoded);

        self::assertEquals($transaction, $restored);
        self::assertSame('v', $restored->string('pkce_verifier'));
        self::assertSame(300, $restored->integer('max_age'));
        self::assertNull($restored->string('max_age'));
        self::assertNull($restored->integer('pkce_verifier'));
    }

    #[Test]
    public function expiryIsInclusive(): void
    {
        $transaction = self::transaction('s');

        self::assertFalse($transaction->isExpired(new DateTimeImmutable('2026-12-14 12:09:59 UTC')));
        self::assertTrue($transaction->isExpired(new DateTimeImmutable('2026-12-14 12:10:00 UTC')));
    }

    /**
     * @return iterable<string, array{array<string, mixed>}>
     */
    public static function invalidData(): iterable
    {
        $valid = self::transaction('s')->toArray();

        yield 'wrong version' => [['v' => 2] + $valid];
        yield 'missing state' => [array_diff_key($valid, ['state' => true])];
        yield 'non-integer timestamp' => [['created_at' => '1'] + $valid];
        yield 'scopes not a list' => [['scopes' => 'api'] + $valid];
        yield 'scopes with non-strings' => [['scopes' => [1]] + $valid];
        yield 'data as list' => [['data' => ['a']] + $valid];
    }

    /**
     * @param array<string, mixed> $data
     */
    #[Test]
    #[DataProvider('invalidData')]
    public function invalidDataIsTreatedAsUnknownTransaction(array $data): void
    {
        $this->expectException(TransactionException::class);

        AuthorizationTransaction::fromArray($data);
    }

    #[Test]
    public function theInMemoryStoreHandsOutTransactionsOnce(): void
    {
        $store = new InMemoryTransactionStore();
        $store->save(self::transaction('a'));

        self::assertSame('a', $store->take('a')?->state);
        self::assertNull($store->take('a'));
        self::assertNull($store->take('b'));
    }

    #[Test]
    public function theArrayStoreWorksOnTheReferencedArray(): void
    {
        $session = ['other' => 'kept'];
        $store = new ArrayTransactionStore($session, clock: new FrozenClock());
        $store->save(self::transaction('a'));

        self::assertSame('kept', $session['other']);
        self::assertIsArray($session['authwerk_transactions']);
        self::assertArrayHasKey('a', $session['authwerk_transactions']);

        $copy = $session;
        $restoredStore = new ArrayTransactionStore($copy);
        self::assertSame('a', $restoredStore->take('a')?->state);
        self::assertNull($restoredStore->take('a'));
        self::assertSame([], $copy['authwerk_transactions']);
    }

    #[Test]
    public function theArrayStorePrunesExpiredAndExcessTransactions(): void
    {
        $session = [];
        $clock = new FrozenClock();
        $store = new ArrayTransactionStore($session, 'tx', 2, $clock);
        $store->save(self::transaction('old'));
        $clock->advance('+601 seconds');
        $store->save(self::transaction('a', [], $clock->now()));
        $store->save(self::transaction('b', [], $clock->now()));
        $store->save(self::transaction('c', [], $clock->now()));

        self::assertIsArray($session['tx']);
        self::assertSame(['b', 'c'], array_keys($session['tx']));
    }

    #[Test]
    #[TestWith(['not-an-array'])]
    #[TestWith([['a' => 'not-an-array']])]
    #[TestWith([['a' => ['v' => 99]]])]
    public function theArrayStoreToleratesCorruptData(mixed $stored): void
    {
        $session = ['authwerk_transactions' => $stored];

        self::assertNull((new ArrayTransactionStore($session))->take('a'));
    }

    #[Test]
    public function authorizationRequestsAreImmutable(): void
    {
        $request = new AuthorizationRequest();
        $extended = $request->withScopes('a', 'b', 'a')->withRedirectUri('https://rp.example/cb')->withParameter('prompt', 'login');

        self::assertNull($request->scopes);
        self::assertSame(['a', 'b'], $extended->scopes);
        self::assertSame('https://rp.example/cb', $extended->redirectUri);
        self::assertSame(['prompt' => 'login'], $extended->parameters);
    }

    #[Test]
    #[TestWith(['state'])]
    #[TestWith(['code_challenge'])]
    #[TestWith(['redirect_uri'])]
    #[TestWith(['scope'])]
    #[TestWith(['request_uri'])]
    public function reservedParametersCannotBeSet(string $name): void
    {
        $this->expectException(InvalidArgumentException::class);

        (new AuthorizationRequest())->withParameter($name, 'x');
    }

    /**
     * @param array<string, mixed> $data
     */
    private static function transaction(string $state, array $data = [], ?DateTimeImmutable $createdAt = null): AuthorizationTransaction
    {
        $createdAt ??= new DateTimeImmutable('2026-12-14 12:00:00 UTC');

        return new AuthorizationTransaction($state, 'https://op.example', 'test', 'https://rp.example/cb', ['api'], $createdAt, $createdAt->modify('+600 seconds'), $data);
    }
}
