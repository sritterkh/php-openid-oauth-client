<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\AuthorizationCode;

use Psr\Clock\ClockInterface;
use Sritterkh\OAuth\Exception\TransactionException;
use Sritterkh\OAuth\Http\SystemClock;

/**
 * Keeps transactions in an array held by reference, typically the session (e.g. $_SESSION or a framework session
 * bag exported as array). Expired transactions are pruned, and the number of pending transactions is limited so a
 * user starting many logins cannot grow the session without bounds.
 */
final class ArrayTransactionStore implements TransactionStore
{
    /** @var array<array-key, mixed> */
    private array $storage;

    /**
     * @param array<array-key, mixed> $storage
     */
    public function __construct(
        array &$storage,
        private readonly string $key = 'oauth_transactions',
        private readonly int $maxPending = 10,
        private readonly ClockInterface $clock = new SystemClock(),
    ) {
        $this->storage = &$storage;
    }

    public function save(AuthorizationTransaction $transaction): void
    {
        $transactions = $this->transactions();
        $now = $this->clock->now()->getTimestamp();
        $transactions = array_filter($transactions, static fn(array $data): bool => \is_int($data['expires_at'] ?? null) && $data['expires_at'] > $now);
        $transactions[$transaction->state] = $transaction->toArray();
        $this->storage[$this->key] = \array_slice($transactions, -$this->maxPending, null, true);
    }

    public function take(string $state): ?AuthorizationTransaction
    {
        $transactions = $this->transactions();
        $data = $transactions[$state] ?? null;
        unset($transactions[$state]);
        $this->storage[$this->key] = $transactions;

        if ($data === null) {
            return null;
        }

        try {
            return AuthorizationTransaction::fromArray($data);
        } catch (TransactionException) {
            return null;
        }
    }

    /**
     * @return array<string, array<array-key, mixed>>
     */
    private function transactions(): array
    {
        $transactions = $this->storage[$this->key] ?? [];
        if (!\is_array($transactions)) {
            return [];
        }

        /** @var array<string, array<array-key, mixed>> */
        return array_filter($transactions, \is_array(...));
    }
}
