# 4D Auth protocol, version 0.1

This document is the contract that every 4D Auth implementation follows. The Node/Next.js, Laravel and Python packages in this repository all implement exactly this, so one browser package works with any of them.

## Overview

A payment is approved only when **both** factors pass for **that exact payment**:

| Factor | Kind | How it is checked |
|---|---|---|
| Passkey (WebAuthn) | something you have | Signs a challenge that is a hash of the payment details. The server verifies the signature with the stored public key. |
| 4D key (gesture) | something you know | Sent with the approval and checked by the server against an Argon2id hash, like a PIN. Locked after 5 wrong tries. |

The passkey signature is checked **before** the 4D key, so nobody can guess 4D keys without holding the user's device.

All byte values in JSON are **base64url without padding** ("b64u" below). All hashes are SHA-256.

## The 4D key format

```
4dkey-v1|STEP,STEP,STEP,...
```

Each step is one of:

| Step | Meaning |
|---|---|
| `R<plane><dir>` | Turn the shape 15° in a rotation plane. `plane` is one of `XY XZ XW YZ YW ZW`, `dir` is `+` or `-`. |
| `P<i>.<j>` | Tap a surface point. `i` is the colour index `0`–`7` (red, orange, yellow, green, cyan, blue, violet, pink), `j` is the marker index `0`–`3` (circle, triangle, square, diamond). |

Rules for a new 4D key: 6 to 12 steps, at least 2 point taps, and at least 1 turn in a plane that contains W (`XW`, `YW` or `ZW`).

The key does not depend on the shape's pose: points belong to the surface, not to the screen. That is why the start pose can change on every payment without changing the key.

## Endpoints

All endpoints are `POST`, take and return JSON, and need a signed-in user (the host app decides who that is). Paths are relative to a prefix you choose, for example `/api/4d`.

| Path | Body | Returns |
|---|---|---|
| `register-options` | `{}` | `{ publicKey }`: WebAuthn creation options (challenge valid 5 minutes) |
| `register-verify` | `{ credential, gesture }` | `{ ok, credentialId }` |
| `pay-challenge` | `{ payee, amount, currency? }` | `{ txId, publicKey, poseSeed, expiresAt }` |
| `pay-approve` | `{ txId, credential, gesture }` | `{ ok, txId, ledgerIndex, approvalHash }` |

Errors return `{ ok: false, error, message }` with a matching HTTP status (see the error table at the end).

### register-options

The server makes 32 random bytes as the challenge, stores it for the user for 5 minutes, and returns:

```json
{
  "publicKey": {
    "challenge": "<b64u>",
    "rp": { "id": "example.com", "name": "Example" },
    "user": { "id": "<b64u of user id>", "name": "...", "displayName": "..." },
    "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }, { "type": "public-key", "alg": -257 }],
    "authenticatorSelection": { "residentKey": "preferred", "userVerification": "required" },
    "attestation": "none",
    "excludeCredentials": [{ "type": "public-key", "id": "<b64u>" }],
    "timeout": 60000
  }
}
```

### register-verify

`credential` is built by the browser package from `navigator.credentials.create()`:

```json
{
  "id": "<b64u>", "rawId": "<b64u>", "type": "public-key",
  "response": {
    "clientDataJSON": "<b64u>",
    "authenticatorData": "<b64u>",
    "publicKey": "<b64u SPKI DER from getPublicKey()>",
    "publicKeyAlgorithm": -7,
    "transports": ["internal"]
  }
}
```

The server checks, in order:

1. A stored, unexpired registration challenge exists for this user and matches `clientData.challenge`. It is deleted on use.
2. `clientData.type` is `webauthn.create` and `clientData.origin` is in the allowed origins list.
3. `authenticatorData` starts with SHA-256 of the RP ID, and the user-present (`0x01`) and user-verified (`0x04`) flags are set.
4. `publicKeyAlgorithm` is `-7` (ES256, P-256 key) or `-257` (RS256, RSA key of at least 2048 bits), and the SPKI key matches it.
5. If the user has **no** 4D key yet, `gesture` must follow the rules above and is stored as an Argon2id hash. If the user **already** has one, `gesture` must match it (a wrong one counts toward the lockout). This stops a stolen session from adding an attacker's passkey.

Then it stores the credential with sign count 0.

### pay-challenge

Input: `payee` (1–120 characters), `amount` (positive integer in minor units, for example paise), `currency` (3 capital letters, default `INR`).

The server creates a transaction:

| Field | Value |
|---|---|
| `id` | random UUID |
| `nonce` | 16 random bytes as 32 lowercase hex characters |
| `issuedAt` | Unix time in milliseconds |
| `expiresAt` | `issuedAt + 60000` |
| `status` | `pending` |

The challenge is:

```
challengeInput = "4d-tx-v1|" + b64u(utf8(userId)) + "|" + b64u(utf8(payee)) + "|" + amount + "|" + currency + "|" + issuedAt + "|" + nonce
challenge      = SHA-256(challengeInput)            (32 bytes)
```

`amount` and `issuedAt` are written as plain decimal integers. The server returns the WebAuthn request options with `challenge = b64u(challenge)`, the user's credentials in `allowCredentials`, `userVerification: "required"`, plus `poseSeed = hex(challenge)`.

**Start pose:** the browser turns the shape from the identity pose by `(poseSeed byte k mod 24) × 15°` in plane k, for k = 0…5 in the order `XY XZ XW YZ YW ZW`.

### pay-approve

`credential` is built from `navigator.credentials.get()`:

```json
{
  "id": "<b64u>", "rawId": "<b64u>", "type": "public-key",
  "response": { "clientDataJSON": "<b64u>", "authenticatorData": "<b64u>", "signature": "<b64u>", "userHandle": "<b64u or null>" }
}
```

The server checks, in this order, and stops at the first failure:

1. **Known request:** the transaction exists and belongs to this user.
2. **Never used:** its status is `pending`.
3. **In time:** now ≤ `expiresAt`.
4. **Not locked:** the user's 4D key is not locked.
5. **Registered device:** `credential.id` is one of this user's credentials.
6. **Details unchanged:** `clientData.type` is `webauthn.get`, `clientData.origin` is allowed, and `clientData.challenge` equals the challenge **recomputed from the stored transaction**.
7. **Signature:** `authenticatorData` starts with SHA-256 of the RP ID, flags UP and UV are set, and the signature over `authenticatorData || SHA-256(clientDataJSON)` verifies with the stored key (ES256 DER signature, or RS256 PKCS#1 v1.5).
8. **4D key:** Argon2id check. On failure the fail count goes up; at 5 the key locks for 15 minutes. On success the count resets.
9. **Not cloned:** if either the stored or the new sign count is non-zero, the new one must be larger than the stored one (many phone passkeys always report 0, which is allowed). The stored count is then updated.
10. **Atomic approve:** `UPDATE … SET status = 'approved' WHERE id = ? AND status = 'pending'`. If no row changed, it is a replay.
11. **Ledger:** the approval is appended to the hash chain (below), and the host app's "approved" hook runs. Only now should money move.

## Ledger

The transaction row keeps `clientDataJSON`, `authenticatorData` and `signature` (b64u strings) after approval.

```
approvalHash = hex(SHA-256("4d-approval-v1|" + txId + "|" + b64u(challenge) + "|" + authenticatorData + "|" + clientDataJSON + "|" + signature))
blockHash    = hex(SHA-256("4d-block-v1|" + index + "|" + prevHash + "|" + approvalHash + "|" + txId + "|" + createdAt))
```

Blocks are numbered from 1. Block 1 has `prevHash` = 64 zeros. `createdAt` is Unix milliseconds. `index` is unique, so two servers appending at once cannot both win; the loser retries.

**Verifying the ledger** walks every block in order and checks the index sequence, the `prevHash` link, the block hash, and that `approvalHash` recomputed from the transaction row (its challenge recomputed from payee, amount and the rest) still matches. Editing any old transaction breaks this.

The chain holds only hashes and ids. You can also publish each block hash somewhere public (a public blockchain or a transparency log) for outside proof; that part is optional and up to the host app.

## Errors

| `error` | HTTP | Meaning |
|---|---|---|
| `unauthenticated` | 401 | No signed-in user |
| `bad_request` | 400 | Missing or invalid field |
| `no_challenge` | 400 | Registration challenge missing, used or expired |
| `bad_client_data` | 400 | Wrong type, origin or challenge in clientDataJSON |
| `bad_authenticator_data` | 400 | Wrong RP ID hash, or user presence or verification missing |
| `bad_key` | 400 | Unsupported or mismatched public key |
| `weak_gesture` | 400 | New 4D key breaks the rules |
| `unknown_tx` | 404 | Transaction not found for this user |
| `tx_used` | 409 | Transaction already approved (replay) |
| `tx_expired` | 410 | Challenge older than 60 seconds |
| `locked` | 423 | Too many wrong 4D keys; body has `lockedUntil` |
| `unknown_credential` | 403 | Passkey not registered to this user |
| `bad_signature` | 401 | Passkey signature does not verify |
| `wrong_gesture` | 401 | Wrong 4D key; body has `remaining` tries |
| `cloned_authenticator` | 403 | Sign count went backwards |
