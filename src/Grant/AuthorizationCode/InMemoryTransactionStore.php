<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\AuthorizationCode;

/**
 * Keeps transactions in memory for the lifetime of the object, e.g. for tests or CLI tools.
 */
final class InMemoryTransactionStore implements TransactionStore
{
    /** @var array<string, AuthorizationTransaction> */
    private array $transactions = [];

    public function save(AuthorizationTransaction $transaction): void
    {
        $this->transactions[$transaction->state] = $transaction;
    }

    public function take(string $state): ?AuthorizationTransaction
    {
        $transaction = $this->transactions[$state] ?? null;
        unset($this->transactions[$state]);

        return $transaction;
    }
}
