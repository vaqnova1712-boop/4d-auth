"""Minimal WebAuthn checks for 4D Auth: ES256 and RS256 passkeys, attestation "none"."""
from __future__ import annotations

import hmac
import json
import struct
from typing import Any, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from .errors import FourDError
from .protocol import from_b64u, is_b64u, sha256


def read_client_data(b64: Any) -> dict:
    if not is_b64u(b64, 8192):
        raise FourDError("bad_client_data", "clientDataJSON is missing or not base64url")
    try:
        cd = json.loads(from_b64u(b64).decode("utf-8"))
    except Exception:
        raise FourDError("bad_client_data", "clientDataJSON is not valid JSON") from None
    if not isinstance(cd, dict):
        raise FourDError("bad_client_data", "clientDataJSON is not valid JSON")
    return cd


def check_client_data(cd: dict, *, type: str, challenge: str, origins: Sequence[str]) -> None:
    if cd.get("type") != type:
        raise FourDError("bad_client_data", f"Expected a {type} ceremony")
    got = cd.get("challenge")
    if not isinstance(got, str) or not hmac.compare_digest(got.encode(), challenge.encode()):
        raise FourDError("bad_client_data", "The signed challenge does not match this request")
    if cd.get("origin") not in origins:
        raise FourDError("bad_client_data", "Origin not allowed")
    if cd.get("crossOrigin") is True:
        raise FourDError("bad_client_data", "Cross-origin requests are not allowed")


def parse_auth_data(b64: Any, rp_id: str) -> dict:
    if not is_b64u(b64, 8192):
        raise FourDError("bad_authenticator_data", "authenticatorData is missing")
    ad = from_b64u(b64)
    if len(ad) < 37:
        raise FourDError("bad_authenticator_data", "authenticatorData is too short")
    if not hmac.compare_digest(ad[:32], sha256(rp_id.encode("utf-8"))):
        raise FourDError("bad_authenticator_data", "RP ID does not match")
    flags = ad[32]
    if not flags & 0x01:
        raise FourDError("bad_authenticator_data", "User presence is missing")
    if not flags & 0x04:
        raise FourDError("bad_authenticator_data", "User verification is missing")
    return {"flags": flags, "sign_count": struct.unpack(">I", ad[33:37])[0]}


def import_key(spki_b64: Any, alg: Any):
    if not is_b64u(spki_b64):
        raise FourDError("bad_key", "Public key is missing")
    try:
        key = load_der_public_key(from_b64u(spki_b64))
    except Exception:
        raise FourDError("bad_key", "Public key is not valid SPKI") from None
    if alg == -7:
        if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
            raise FourDError("bad_key", "ES256 needs a P-256 key")
    elif alg == -257:
        if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
            raise FourDError("bad_key", "RS256 needs an RSA key of 2048 bits or more")
    else:
        raise FourDError("bad_key", "Only ES256 (-7) and RS256 (-257) passkeys are supported")
    return key


def verify_signature(*, public_key: str, alg: int, authenticator_data: str, client_data_json: str, signature: Any) -> None:
    key = import_key(public_key, alg)
    if not is_b64u(signature, 2048):
        raise FourDError("bad_signature", "Signature is missing")
    data = from_b64u(authenticator_data) + sha256(from_b64u(client_data_json))
    try:
        if alg == -7:
            key.verify(from_b64u(signature), data, ec.ECDSA(hashes.SHA256()))
        else:
            key.verify(from_b64u(signature), data, padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, ValueError):
        raise FourDError("bad_signature", "Passkey signature does not verify") from None
