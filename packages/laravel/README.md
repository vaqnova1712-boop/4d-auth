# vaqnova/4d-auth

[4D Auth](https://github.com/vaqnova1712-boop/4d-auth) for Laravel 10, 11 and 12: passkey + 4D key approval for each payment, with a hash-chained ledger. No extra PHP packages: it uses OpenSSL and Argon2id from PHP itself (PHP must be built with Argon2, as most builds are).

```bash
composer require vaqnova/4d-auth
php artisan migrate
```

## Configure

```env
FOURD_RP_ID=vaqnova.com
FOURD_RP_NAME=Vaqnova
FOURD_ORIGINS=https://vaqnova.com,https://www.vaqnova.com
```

Publish the config if you want to change routes or middleware:

```bash
php artisan vendor:publish --tag=fourd-config
```

Routes: `POST /api/4d/{register-options|register-verify|pay-challenge|pay-approve}` behind `['web', 'auth']`. For a token API use `['api', 'auth:sanctum']`.

## Move the money when a payment is approved

```php
use Illuminate\Support\Facades\Event;
use Vaqnova\FourDAuth\Laravel\PaymentApproved;

Event::listen(function (PaymentApproved $e) {
    // $e->tx: id, user_id, payee, amount (minor units), currency, approval_hash, ledger_index
    // Make this idempotent by $e->tx['id'].
});
```

## Blade

```blade
<meta name="csrf-token" content="{{ csrf_token() }}">

<fourd-pad id="pad"></fourd-pad>
<button id="pay">Pay ₹5,000</button>

<script type="module">
  import { createFourDClient } from 'https://cdn.jsdelivr.net/npm/@vaqnova/4d-pad@0.1.0/src/index.js';
  const api = createFourDClient({ headers: { 'X-CSRF-TOKEN': document.querySelector('meta[name=csrf-token]').content } });
  const pad = document.getElementById('pad');
  let ch;
  document.getElementById('pay').onclick = async () => {
    if (!ch) { ch = await api.requestPayment({ payee: 'Rahul Sharma', amount: 500000 }); pad.poseSeed = ch.poseSeed; return; }
    const res = await api.approvePayment(ch, pad.value);
    alert('Approved, ledger block ' + res.ledgerIndex);
  };
</script>
```

## Without Laravel

`Vaqnova\FourDAuth\Core\FourD` is framework-free. Give it any `Store` and call `$fourd->handle($action, $user, $body)`, which returns `[$status, $json]`. `verifyLedger()` checks the hash chain.

MIT © Vaqnova
