<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Pipeline;

use Sritterkh\OAuth\Client\ClientContext;

/**
 * The authorization request while contributors add parameters and transaction data to it.
 */
final class AuthorizationRequestBuilder
{
    /** @var array<string, mixed> */
    private array $transactionData = [];

    /**
     * @param array<string, string> $parameters
     */
    public function __construct(
        public readonly ClientContext $context,
        private array $parameters,
    ) {}

    public function set(string $name, string $value): void
    {
        $this->parameters[$name] = $value;
    }

    public function get(string $name): ?string
    {
        return $this->parameters[$name] ?? null;
    }

    public function remove(string $name): void
    {
        unset($this->parameters[$name]);
    }

    /**
     * @return array<string, string>
     */
    public function parameters(): array
    {
        return $this->parameters;
    }

    /**
     * Stores a value in the transaction, to be used when the response arrives (e.g. the PKCE verifier).
     * Values must be JSON-serialisable because frameworks persist transactions.
     */
    public function setTransactionData(string $key, string|int|bool|null $value): void
    {
        $this->transactionData[$key] = $value;
    }

    /**
     * @return array<string, mixed>
     */
    public function transactionData(): array
    {
        return $this->transactionData;
    }
}
