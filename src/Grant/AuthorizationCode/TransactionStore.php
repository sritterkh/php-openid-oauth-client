<?php

declare(strict_types=1);

namespace Sritterkh\OAuth\Grant\AuthorizationCode;

/**
 * Keeps pending authorization transactions between the redirect to the authorization server and the callback.
 *
 * Implementations must bind transactions to the user agent (e.g. store them in the session). A store shared by all
 * users would defeat the CSRF protection provided by "state".
 */
interface TransactionStore
{
    public function save(AuthorizationTransaction $transaction): void;

    /**
     * Returns and removes the transaction with the given state. A transaction can be taken only once.
     */
    public function take(string $state): ?AuthorizationTransaction;
}
