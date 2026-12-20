<?php

namespace Vaqnova\FourDAuth\Laravel;

use Illuminate\Foundation\Events\Dispatchable;

/**
 * Fired after a payment passes every 4D Auth check and is written to the ledger.
 * Listen for it to move the money. $tx has id, user_id, payee, amount, currency,
 * approval_hash and ledger_index.
 */
final class PaymentApproved
{
    use Dispatchable;

    public function __construct(public readonly array $tx)
    {
    }
}
