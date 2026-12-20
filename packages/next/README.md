# @vaqnova/4d-auth-next

The Node server for [4D Auth](https://github.com/vaqnova1712-boop/4d-auth): passkey + 4D key approval for each payment, with a hash-chained ledger. Built on the Fetch API, so it runs in **Next.js** (App Router), **Hono**, **Remix**, **Bun**, and in **Express** or plain `node:http` through `fourd.node()`.

```bash
npm i @vaqnova/4d-auth-next @vaqnova/4d-pad pg
```

## Set up

1. Create the tables with `postgres.sql` (included in the package; works on Supabase).
2. Create the instance:

```ts
// lib/fourd.ts
import { Pool } from 'pg';
import { createFourD, PgStore } from '@vaqnova/4d-auth-next';
import { auth } from '@/auth'; // your auth (NextAuth, Clerk, Supabase...)

export const fourd = createFourD({
  rpId: 'vaqnova.com',                 // your domain
  rpName: 'Vaqnova',
  origins: ['https://vaqnova.com'],    // exact origins, no trailing slash
  store: new PgStore(new Pool({ connectionString: process.env.DATABASE_URL })),
  getUser: async () => {
    const session = await auth();
    return session?.user ? { id: session.user.id, name: session.user.email } : null;
  },
  onApproved: async (tx) => {
    // Every check passed and the approval is on the ledger. Move tx.amount to tx.payee here.
    // Make this idempotent by tx.id.
  },
});
```

3. One route for all four endpoints:

```ts
// app/api/4d/[action]/route.ts
import { fourd } from '@/lib/fourd';
export const runtime = 'nodejs';
export const POST = fourd.nextRoute;
```

### Express

```js
app.post('/api/4d/:action', (req, res) => fourd.node(req, res, req.params.action));
// getUser receives (request, { req }), so you can read req.user or req.session
```

## Options

| Option | Default | |
|---|---|---|
| `rpId`, `origins`, `store`, `getUser` | required | |
| `rpName` | `rpId` | Shown in the passkey prompt |
| `onApproved(tx)` | | Called once per approved payment |
| `txTtlMs` | `60000` | Challenge lifetime |
| `maxFails`, `lockMs` | `5`, `900000` | 4D key lockout |
| `hashGesture`, `verifyGesture` | Argon2id via `@node-rs/argon2` | Swap the hasher |

`fourd.verifyLedger()` returns `{ ok, blocks, bad }`. Run it on a schedule.

Stores: `PgStore(pool)` for Postgres, `MemoryStore` for tests, or implement the same methods for any database.

MIT © Vaqnova
