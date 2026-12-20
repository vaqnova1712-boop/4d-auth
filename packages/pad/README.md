# @vaqnova/4d-pad

The browser half of [4D Auth](https://github.com/vaqnova1712-boop/4d-auth): the `<fourd-pad>` web component (a Klein bottle drawn from 4D) and a zero-dependency passkey client. Works with the Next.js, Laravel and Python servers, and in any framework or plain HTML.

```bash
npm i @vaqnova/4d-pad
```

Or without a bundler:

```html
<script type="module" src="https://cdn.jsdelivr.net/npm/@vaqnova/4d-pad@0.1.0/src/index.js"></script>
```

## The pad

```html
<fourd-pad id="pad" mode="create"></fourd-pad>
```

| | |
|---|---|
| `mode="create"` | Shows each step, for creating a key. Default `enter` shows only dots. |
| `pad.value` | The 4D key string, e.g. `4dkey-v1|RXW+,P1.1,P5.0,RYW-,P7.3,RXY+` |
| `pad.validation` | `{ valid, steps, taps, wTurns, bits, problems }` for a new key |
| `pad.poseSeed = hex` | Start pose for a payment (from the server). Clears the steps. |
| `pad.clear()`, `pad.undo()`, `pad.resetPose()` | |
| `change` event | `event.detail` has `value`, `length` and the validation fields |
| `disabled` attribute | Ignore input |

A 4D key is 6–12 steps with at least 2 point taps and 1 turn through W (`XW`, `YW` or `ZW`). Points belong to the surface, so the key stays the same whatever the start pose.

Theme it with CSS custom properties on the element: `--fourd-bg`, `--fourd-surface`, `--fourd-line`, `--fourd-ink`, `--fourd-muted`, `--fourd-accent`. Parts: `canvas`, `hint`, `pad`, `tray`.

## The client

```js
import { createFourDClient } from '@vaqnova/4d-pad';

const api = createFourDClient({
  baseUrl: '/api/4d',
  // Laravel/Django session apps: send the CSRF token
  headers: { 'X-CSRF-TOKEN': document.querySelector('meta[name=csrf-token]')?.content ?? '' },
});

// Once per device
await api.register(pad.value);

// Every payment
const ch = await api.requestPayment({ payee: 'Rahul Sharma', amount: 500000, currency: 'INR' }); // minor units
pad.poseSeed = ch.poseSeed;
// ...user enters the 4D key...
const { ledgerIndex } = await api.approvePayment(ch, pad.value);
```

Errors throw `FourDError` with a `code` (`wrong_gesture`, `locked`, `tx_expired`…) and `data` (e.g. `data.remaining`). See [PROTOCOL.md](https://github.com/vaqnova1712-boop/4d-auth/blob/main/PROTOCOL.md).

### React / Next.js

The package is safe to import during server rendering; the element registers itself in the browser.

```tsx
'use client';
import { useRef } from 'react';
import '@vaqnova/4d-pad';
import type { FourDPad } from '@vaqnova/4d-pad';

export function Pad() {
  const ref = useRef<FourDPad>(null);
  return <fourd-pad ref={ref} mode="enter" />;
}
```

For TypeScript, declare the tag once:

```ts
declare global { namespace JSX { interface IntrinsicElements { 'fourd-pad': any } } }
```

MIT © Vaqnova
