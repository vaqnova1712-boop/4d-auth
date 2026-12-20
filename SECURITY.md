# Security

## Status

4D Auth is **v0.1, alpha, and not independently audited**. It is built from well-studied parts (WebAuthn passkeys, Argon2id, SHA-256), and every package is tested against a real passkey flow, but treat it like any new security code: review it, test it in your app, and get an audit before you rely on it for real money.

## Reporting a vulnerability

Please **do not** open a public issue. Use GitHub's private reporting: the **Security** tab of this repository → **Report a vulnerability**. We aim to reply within 3 working days and will credit you in the release notes unless you ask us not to.

## What 4D Auth protects against

| Threat | Protection |
|---|---|
| Phishing site asks for the code | Passkeys only sign for your real domain (RP ID and origin are checked) |
| SIM swap or stolen OTP | No OTP; the passkey lives on the user's device |
| Amount or payee changed in transit | The passkey signs a hash of payee, amount, time and nonce; the server recomputes it from its own record |
| Replay of an old approval | Single-use transaction, atomic `pending → approved` update, 60-second expiry |
| Stolen phone that is unlocked | The 4D key is still needed; 5 wrong tries lock it for 15 minutes |
| Guessing 4D keys from a stolen session | The passkey signature is checked first, so guesses need the device |
| Stolen session adds the attacker's passkey | Adding a passkey requires the existing 4D key |
| Cloned authenticator | Sign counter must increase when the authenticator uses one |
| Someone edits payment history | Hash-chained ledger; `verifyLedger()` finds the edited block |

## What it does not protect against

- **Malware on the user's device** that controls the screen while they approve. Show payee and amount clearly so users know what they are signing.
- **A user tricked into approving** a payment they think is something else. Same advice.
- **A fully compromised server.** The ledger makes quiet edits detectable, but an attacker with your server can still approve payments their way. Publish block hashes somewhere outside your server (a public blockchain or transparency log) if you need outside proof.
- **Weak 4D keys.** A 4D key is a knowledge factor like a PIN: about 33 bits for 6 random steps, up to about 65 bits for 12. People pick patterns, so the lockout and the passkey carry most of the weight.

## Deployment checklist

- Serve only over HTTPS and set `rpId` and `origins` exactly.
- Never log request bodies of `register-verify` or `pay-approve` (they contain the 4D key).
- Rate-limit the endpoints per user and per IP.
- Keep the `fourd_*` tables server-only. On Supabase, `sql/postgres.sql` turns on row level security with no policies.
- Move money only in the approved hook (`onApproved`, `PaymentApproved`, `on_approved`), and make it idempotent by transaction id.
- Run `verifyLedger()` on a schedule and alert on failures.
