"""Hashes and formats from PROTOCOL.md. Must stay byte-for-byte identical across languages."""
from __future__ import annotations

import base64
import hashlib
import math
import re
from typing import Any, Mapping

ZERO_HASH = "0" * 64
GESTURE_PREFIX = "4dkey-v1|"
_STEP_RE = re.compile(r"^(R(XY|XZ|XW|YZ|YW|ZW)[+-]|P[0-7]\.[0-3])$")
_B64U_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def from_b64u(s: str) -> bytes:
    s = str(s)
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def is_b64u(s: Any, max_len: int = 4096) -> bool:
    return isinstance(s, str) and 0 < len(s) <= max_len and bool(_B64U_RE.match(s))


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def challenge_for(tx: Mapping[str, Any]) -> bytes:
    """32-byte challenge for a transaction."""
    parts = [
        "4d-tx-v1",
        b64u(str(tx["user_id"]).encode("utf-8")),
        b64u(str(tx["payee"]).encode("utf-8")),
        str(int(tx["amount"])),
        str(tx["currency"]),
        str(int(tx["issued_at"])),
        str(tx["nonce"]),
    ]
    return sha256("|".join(parts).encode("utf-8"))


def approval_hash(tx_id: str, challenge_b64: str, authenticator_data: str, client_data_json: str, signature: str) -> str:
    return sha256_hex(f"4d-approval-v1|{tx_id}|{challenge_b64}|{authenticator_data}|{client_data_json}|{signature}")


def block_hash(b: Mapping[str, Any]) -> str:
    return sha256_hex(f"4d-block-v1|{int(b['index'])}|{b['prev_hash']}|{b['approval_hash']}|{b['tx_id']}|{int(b['created_at'])}")


def validate_gesture(value: Any) -> dict:
    """Check a new 4D key: 6-12 steps, 2+ point taps, 1+ turn through W."""
    if not isinstance(value, str) or not value.startswith(GESTURE_PREFIX) or len(value) > 200:
        return {"valid": False, "problems": ["format"]}
    parts = value[len(GESTURE_PREFIX):].split(",")
    if any(not _STEP_RE.match(p) for p in parts):
        return {"valid": False, "problems": ["format"]}
    taps = sum(1 for p in parts if p[0] == "P")
    w_turns = sum(1 for p in parts if p[0] == "R" and "W" in p)
    problems = []
    if len(parts) < 6:
        problems.append("too_short")
    if len(parts) > 12:
        problems.append("too_long")
    if taps < 2:
        problems.append("need_two_taps")
    if w_turns < 1:
        problems.append("need_w_turn")
    return {"valid": not problems, "problems": problems, "bits": round(len(parts) * math.log2(44))}
