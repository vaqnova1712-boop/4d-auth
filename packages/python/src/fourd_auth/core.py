"""4D Auth server core. Implements PROTOCOL.md on top of any store."""
from __future__ import annotations

import os
import re
import time
import uuid
from typing import Any, Callable, Mapping, Optional, Sequence

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .errors import FourDError
from .protocol import ZERO_HASH, approval_hash, b64u, block_hash, challenge_for, is_b64u, validate_gesture
from .webauthn import check_client_data, import_key, parse_auth_data, read_client_data, verify_signature

_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_hasher = PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1)


def _hash_gesture(gesture: str) -> str:
    return _hasher.hash(gesture)


def _verify_gesture(hash_: str, gesture: str) -> bool:
    try:
        return _hasher.verify(hash_, gesture)
    except (VerificationError, InvalidHashError):
        return False


def _user_field(user: Any, *names: str) -> Any:
    for n in names:
        if isinstance(user, Mapping) and user.get(n) is not None:
            return user[n]
        if not isinstance(user, Mapping) and getattr(user, n, None) is not None:
            return getattr(user, n)
    return None


class FourD:
    """
    fourd = FourD(rp_id="vaqnova.com", origins=["https://vaqnova.com"], store=SQLStore(engine))

    `user` arguments are a dict (or object) with `id`, and optionally `name` and `display_name`.
    """

    def __init__(
        self,
        *,
        rp_id: str,
        origins: Sequence[str],
        store: Any,
        rp_name: Optional[str] = None,
        tx_ttl_ms: int = 60_000,
        max_fails: int = 5,
        lock_ms: int = 15 * 60_000,
        now: Optional[Callable[[], int]] = None,
        on_approved: Optional[Callable[[dict], None]] = None,
        hash_gesture: Callable[[str], str] = _hash_gesture,
        verify_gesture: Callable[[str, str], bool] = _verify_gesture,
    ):
        if not rp_id or not origins or store is None:
            raise ValueError("FourD needs rp_id, origins and store")
        self.rp_id = rp_id
        self.rp_name = rp_name or rp_id
        self.origins = list(origins)
        self.store = store
        self.tx_ttl_ms = tx_ttl_ms
        self.reg_ttl_ms = 5 * 60_000
        self.max_fails = max_fails
        self.lock_ms = lock_ms
        self.now = now or (lambda: int(time.time() * 1000))
        self.on_approved = on_approved
        self.hash_gesture = hash_gesture
        self.verify_gesture = verify_gesture

    # ---- helpers ----
    def _check_gesture(self, user_id: str, secret: dict, gesture: Any) -> None:
        if secret.get("locked_until") and secret["locked_until"] > self.now():
            raise FourDError("locked", "Too many wrong 4D keys. Try again later.", lockedUntil=secret["locked_until"])
        ok = isinstance(gesture, str) and len(gesture) <= 200 and self.verify_gesture(secret["hash"], gesture)
        if not ok:
            fails = int(secret.get("fails") or 0) + 1
            if fails >= self.max_fails:
                locked_until = self.now() + self.lock_ms
                self.store.set_secret_fails(user_id, 0, locked_until)
                raise FourDError("locked", "Too many wrong 4D keys. Try again later.", lockedUntil=locked_until)
            self.store.set_secret_fails(user_id, fails, None)
            raise FourDError("wrong_gesture", "Wrong 4D key.", remaining=self.max_fails - fails)
        if secret.get("fails") or secret.get("locked_until"):
            self.store.set_secret_fails(user_id, 0, None)

    def _append_block(self, a_hash: str, tx_id: str) -> dict:
        for _ in range(8):
            last = self.store.last_block()
            b = {
                "index": int(last["index"]) + 1 if last else 1,
                "prev_hash": last["hash"] if last else ZERO_HASH,
                "approval_hash": a_hash,
                "tx_id": tx_id,
                "created_at": self.now(),
            }
            b["hash"] = block_hash(b)
            if self.store.insert_block(b):
                return b
        raise RuntimeError("Could not append a ledger block after 8 tries")

    # ---- endpoints ----
    def register_options(self, user: Any) -> dict:
        user_id = str(_user_field(user, "id"))
        challenge = b64u(os.urandom(32))
        self.store.save_reg_challenge(user_id, challenge, self.now() + self.reg_ttl_ms)
        name = _user_field(user, "name") or user_id
        return {
            "publicKey": {
                "challenge": challenge,
                "rp": {"id": self.rp_id, "name": self.rp_name},
                "user": {"id": b64u(user_id.encode("utf-8")), "name": name, "displayName": _user_field(user, "display_name", "displayName") or name},
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}],
                "authenticatorSelection": {"residentKey": "preferred", "userVerification": "required"},
                "attestation": "none",
                "excludeCredentials": [{"type": "public-key", "id": c["id"]} for c in self.store.list_credentials(user_id)],
                "timeout": 60_000,
            }
        }

    def register_verify(self, user: Any, body: Mapping[str, Any]) -> dict:
        user_id = str(_user_field(user, "id"))
        cred = (body or {}).get("credential") or {}
        r = cred.get("response") or {}
        if not is_b64u(cred.get("id"), 512) or (cred.get("rawId") and cred.get("rawId") != cred.get("id")) or not isinstance(r.get("publicKeyAlgorithm"), int):
            raise FourDError("bad_request", "credential is missing or malformed")
        cd = read_client_data(r.get("clientDataJSON"))
        reg = self.store.take_reg_challenge(user_id, cd["challenge"]) if isinstance(cd.get("challenge"), str) else None
        if not reg or reg["expires_at"] < self.now():
            raise FourDError("no_challenge", "Registration challenge is missing or expired. Start again.")
        check_client_data(cd, type="webauthn.create", challenge=reg["challenge"], origins=self.origins)
        parse_auth_data(r.get("authenticatorData"), self.rp_id)
        import_key(r.get("publicKey"), r.get("publicKeyAlgorithm"))
        if self.store.get_credential(cred["id"]):
            raise FourDError("bad_request", "This passkey is already registered")

        gesture = body.get("gesture")
        secret = self.store.get_secret(user_id)
        if not secret:
            v = validate_gesture(gesture)
            if not v["valid"]:
                raise FourDError("weak_gesture", "4D key needs 6-12 steps, 2 point taps and a turn through W.", problems=v["problems"])
            self.store.save_secret(user_id, self.hash_gesture(gesture))
        else:
            self._check_gesture(user_id, secret, gesture)

        transports = r.get("transports") if isinstance(r.get("transports"), list) else []
        self.store.save_credential({
            "id": cred["id"],
            "user_id": user_id,
            "public_key": r["publicKey"],
            "alg": r["publicKeyAlgorithm"],
            "sign_count": 0,
            "transports": [str(t) for t in transports[:8]],
            "created_at": self.now(),
        })
        return {"credentialId": cred["id"]}

    def pay_challenge(self, user: Any, body: Mapping[str, Any]) -> dict:
        user_id = str(_user_field(user, "id"))
        body = body or {}
        payee = body.get("payee").strip() if isinstance(body.get("payee"), str) else ""
        amount = body.get("amount")
        currency = body.get("currency") or "INR"
        if not payee or len(payee) > 120:
            raise FourDError("bad_request", "payee must be 1-120 characters")
        if not isinstance(amount, int) or isinstance(amount, bool) or amount <= 0 or amount > 2**53 - 1:
            raise FourDError("bad_request", "amount must be a positive whole number in minor units (paise, cents)")
        if not isinstance(currency, str) or not _CURRENCY_RE.match(currency):
            raise FourDError("bad_request", "currency must be 3 capital letters")
        creds = self.store.list_credentials(user_id)
        if not creds:
            raise FourDError("unknown_credential", "Register a passkey and 4D key first")
        issued_at = self.now()
        tx = {
            "id": str(uuid.uuid4()),
            "user_id": user_id,
            "payee": payee,
            "amount": amount,
            "currency": currency,
            "nonce": os.urandom(16).hex(),
            "issued_at": issued_at,
            "expires_at": issued_at + self.tx_ttl_ms,
            "status": "pending",
        }
        self.store.create_tx(tx)
        ch = challenge_for(tx)
        return {
            "txId": tx["id"],
            "poseSeed": ch.hex(),
            "expiresAt": tx["expires_at"],
            "publicKey": {
                "challenge": b64u(ch),
                "rpId": self.rp_id,
                "allowCredentials": [
                    {"type": "public-key", "id": c["id"], **({"transports": c["transports"]} if c.get("transports") else {})}
                    for c in creds
                ],
                "userVerification": "required",
                "timeout": self.tx_ttl_ms,
            },
        }

    def pay_approve(self, user: Any, body: Mapping[str, Any]) -> dict:
        user_id = str(_user_field(user, "id"))
        body = body or {}
        tx_id, cred, gesture = body.get("txId"), body.get("credential") or {}, body.get("gesture")
        r = cred.get("response") or {}
        if not isinstance(tx_id, str) or not is_b64u(cred.get("id"), 512) or not r:
            raise FourDError("bad_request", "txId and credential are required")

        tx = self.store.get_tx(tx_id)
        if not tx or tx["user_id"] != user_id:
            raise FourDError("unknown_tx", "Payment request not found")
        if tx["status"] != "pending":
            raise FourDError("tx_used", "This payment was already approved")
        if self.now() > int(tx["expires_at"]):
            raise FourDError("tx_expired", "This payment challenge expired. Start the payment again.")

        secret = self.store.get_secret(user_id)
        if not secret:
            raise FourDError("unknown_credential", "No 4D key registered")
        if secret.get("locked_until") and secret["locked_until"] > self.now():
            raise FourDError("locked", "Too many wrong 4D keys. Try again later.", lockedUntil=secret["locked_until"])

        stored = self.store.get_credential(cred["id"])
        if not stored or stored["user_id"] != user_id:
            raise FourDError("unknown_credential", "This passkey is not registered to you")

        challenge_b64 = b64u(challenge_for(tx))
        check_client_data(read_client_data(r.get("clientDataJSON")), type="webauthn.get", challenge=challenge_b64, origins=self.origins)
        sign_count = parse_auth_data(r.get("authenticatorData"), self.rp_id)["sign_count"]
        verify_signature(public_key=stored["public_key"], alg=int(stored["alg"]), authenticator_data=r["authenticatorData"], client_data_json=r["clientDataJSON"], signature=r.get("signature"))

        self._check_gesture(user_id, secret, gesture)

        prev = int(stored.get("sign_count") or 0)
        if (sign_count != 0 or prev != 0) and sign_count <= prev:
            raise FourDError("cloned_authenticator", "Passkey counter went backwards; it may be cloned")
        if sign_count != prev:
            self.store.update_sign_count(stored["id"], sign_count)

        a_hash = approval_hash(tx["id"], challenge_b64, r["authenticatorData"], r["clientDataJSON"], r["signature"])
        won = self.store.approve_tx(tx["id"], {
            "approved_at": self.now(),
            "credential_id": stored["id"],
            "client_data_json": r["clientDataJSON"],
            "authenticator_data": r["authenticatorData"],
            "signature": r["signature"],
            "approval_hash": a_hash,
        })
        if not won:
            raise FourDError("tx_used", "This payment was already approved")
        block = self._append_block(a_hash, tx["id"])
        if self.on_approved:
            self.on_approved({**tx, "status": "approved", "approval_hash": a_hash, "ledger_index": block["index"]})
        return {"txId": tx["id"], "ledgerIndex": block["index"], "approvalHash": a_hash}

    def verify_ledger(self) -> dict:
        blocks = self.store.list_blocks()
        bad, prev = [], ZERO_HASH
        for k, b in enumerate(blocks):
            good = int(b["index"]) == k + 1 and b["prev_hash"] == prev and block_hash(b) == b["hash"]
            tx = self.store.get_tx(b["tx_id"])
            if not tx or tx["status"] != "approved":
                good = False
            elif approval_hash(tx["id"], b64u(challenge_for(tx)), tx["authenticator_data"], tx["client_data_json"], tx["signature"]) != b["approval_hash"]:
                good = False
            if not good:
                bad.append(int(b["index"]))
            prev = b["hash"]
        return {"ok": not bad, "blocks": len(blocks), "bad": bad}

    # ---- framework glue ----
    ACTIONS = {
        "register-options": "register_options",
        "register-verify": "register_verify",
        "pay-challenge": "pay_challenge",
        "pay-approve": "pay_approve",
    }

    def handle(self, action: str, user: Any, body: Optional[Mapping[str, Any]]) -> tuple[int, dict]:
        """Run one endpoint. Returns (http_status, json_dict). Use from any framework."""
        name = self.ACTIONS.get(action)
        if not name:
            return 404, {"ok": False, "error": "not_found", "message": "Unknown 4D Auth action"}
        try:
            if not user or _user_field(user, "id") is None:
                raise FourDError("unauthenticated", "Sign in first")
            if body is not None and not isinstance(body, Mapping):
                raise FourDError("bad_request", "Body must be a JSON object")
            fn = getattr(self, name)
            out = fn(user) if name == "register_options" else fn(user, body or {})
            return 200, {"ok": True, **out}
        except FourDError as e:
            return e.status, e.to_dict()
