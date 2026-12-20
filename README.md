# 4D Auth

**Approve payments with a passkey plus a 4D key: a short sequence of turns and taps on a Klein bottle drawn from four dimensions.**

Open source, MIT licensed, by [Vaqnova](https://vaqnova.com). Packages for **Next.js / Node**, **Laravel** and **Python** (FastAPI, Django, Flask), plus a browser web component that works with all of them.

> Status: **v0.1, alpha.** The protocol is tested end to end with real passkeys, but the code has not had an independent security audit. Read [SECURITY.md](SECURITY.md) before you put real money behind it.

## What it does

Most apps approve a payment with an SMS OTP. 4D Auth replaces that with two factors that are tied to **that exact payment**:

| Layer | What it stops |
|---|---|
| **Passkey** (WebAuthn) signs a challenge that is a hash of the payee, amount, time and a random nonce | Phishing sites, SIM swaps, stolen OTPs, an attacker changing the amount in transit |
| **4D key**: 6–12 turns and taps on a 4D Klein bottle, checked with Argon2id, locked after 5 wrong tries | A stolen or unlocked phone on its own |
| **One-time challenge** that expires in 60 seconds, approved with one atomic database update | Replaying an old approval |
| **Random start pose** for the shape on every payment | Replaying screen taps, smudge patterns |
| **Hash-chained ledger** of every approval | Someone quietly editing payment history later |

The passkey signature is checked **before** the 4D key, so nobody can guess 4D keys without the user's device.

It is not magic and not "unbreakable": no login system is. Its strength comes from well-studied parts (passkeys, Argon2id, SHA-256 hash chains) combined so each covers the others' gaps. The 4D shape makes the knowledge factor memorable and hard to shoulder-surf.

```mermaid
sequenceDiagram
    participant U as User + phone
    participant B as Browser (<fourd-pad>)
    participant S as Your server (4D Auth)
    B->>S: pay-challenge { payee, amount }
    S-->>B: challenge = SHA-256(user, payee, amount, time, nonce), poseSeed
    B->>U: Klein bottle at a new start pose
    U->>B: 4D key (turns + taps), then fingerprint / screen lock
    B->>S: pay-approve { passkey signature, 4D key }
    S->>S: signature over this exact payment? 4D key right? not used? not expired?
    S-->>B: approved, ledger block #n
```

## Packages

| Package | For | Install |
|---|---|---|
| [`@vaqnova/4d-pad`](packages/pad) | Browser: `<fourd-pad>` web component + passkey client, zero dependencies | `npm i @vaqnova/4d-pad` |
| [`@vaqnova/4d-auth-next`](packages/next) | Next.js, Express, Hono, any Node 18+ server | `npm i @vaqnova/4d-auth-next` |
| [`vaqnova/4d-auth`](packages/laravel) | Laravel 10, 11, 12 | `composer require vaqnova/4d-auth` |
| [`vaqnova-4d-auth`](packages/python) | FastAPI, Django, Flask | `pip install "vaqnova-4d-auth[all]"` |

All three servers follow the same [protocol](PROTOCOL.md) and use the **same database tables**, so you can switch stacks without migrating data.

## Quick start

### 1. Browser (same for every backend)

```html
<fourd-pad id="pad"></fourd-pad>
<button id="pay">Pay ₹5,000</button>

<script type="module">
  import { createFourDClient } from '@vaqnova/4d-pad';
  const api = createFourDClient({ baseUrl: '/api/4d' });
  const pad = document.getElementById('pad');

  // Once per device: pad in mode="create", then
  // await api.register(pad.value);

  document.getElementById('pay').onclick = async () => {
    const ch = await api.requestPayment({ payee: 'Rahul Sharma', amount: 500000 }); // paise
    pad.poseSeed = ch.poseSeed;               // new start pose for this payment
    // ...user enters their 4D key on the pad, then:
    const res = await api.approvePayment(ch, pad.value);
    console.log('approved, ledger block', res.ledgerIndex);
  };
</script>
```

### 2a. Next.js

```ts
// lib/fourd.ts
import { Pool } from 'pg';
import { createFourD, PgStore } from '@vaqnova/4d-auth-next';

export const fourd = createFourD({
  rpId: 'vaqnova.com',
  rpName: 'Vaqnova',
  origins: ['https://vaqnova.com'],
  store: new PgStore(new Pool({ connectionString: process.env.DATABASE_URL })),
  getUser: async (req) => /* your session */ ({ id: 'user-id', name: 'user@example.com' }),
  onApproved: async (tx) => { /* move tx.amount to tx.payee here */ },
});

// app/api/4d/[action]/route.ts
import { fourd } from '@/lib/fourd';
export const runtime = 'nodejs';
export const POST = fourd.nextRoute;
```

Create the tables with [`sql/postgres.sql`](sql/postgres.sql) (works on Supabase).

### 2b. Laravel

```bash
composer require vaqnova/4d-auth
php artisan migrate
```

```env
FOURD_RP_ID=vaqnova.com
FOURD_ORIGINS=https://vaqnova.com
```

Routes appear at `POST /api/4d/{action}` behind `web` + `auth`. Listen for `Vaqnova\FourDAuth\Laravel\PaymentApproved` to move the money.

### 2c. Python (FastAPI)

```python
from sqlalchemy import create_engine
from fourd_auth import FourD, SQLStore
from fourd_auth.fastapi import fourd_router

store = SQLStore(create_engine(DATABASE_URL)); store.create_tables()
fourd = FourD(rp_id="vaqnova.com", origins=["https://vaqnova.com"], store=store, on_approved=move_money)
app.include_router(fourd_router(fourd, get_current_user), prefix="/api/4d")
```

Django and Flask: call `fourd.handle(action, user, body)` from one view. See the [Python README](packages/python).

## Try it

Open [`demo/index.html`](demo/index.html) in a browser for a self-contained demo: create a 4D key, approve payments, and try the attacks (changed amount, replay, expired challenge, edited receipt).

## Tests

| Suite | What it proves |
|---|---|
| `tests/e2e` | Real passkeys from Chrome's virtual authenticator against the Node server, with the in-memory and Postgres stores: registration, approval, wrong key, lockout, replay, swapped payment, expiry, second device, ledger tamper |
| `packages/python/tests` | Replays the recorded browser flow; must produce the **same approval hash** as Node |
| `packages/laravel/tests` | Same replay against the PHP core |

```bash
# Node end to end (needs Chrome and: pip install playwright)
(cd packages/next && npm install) && (cd tests && npm install)
node tests/e2e/server.mjs & python tests/e2e/run.py

# Python (needs: pip install -e "packages/python[all]" httpx)
python packages/python/tests/test_flow.py

# PHP 8.1+
php packages/laravel/tests/flow_test.php
```

## Payments and the law

4D Auth gives you two factors, one of them dynamic, bound to each payment. If you move real money in India, the bank or licensed payment company that holds the customer's account is responsible for authentication under RBI rules, so 4D Auth fits inside your own app (wallet credits, admin approvals, high-value actions) or as a factor a regulated partner adopts. Talk to a compliance expert before launch.

## License

MIT © 2026 Vaqnova
