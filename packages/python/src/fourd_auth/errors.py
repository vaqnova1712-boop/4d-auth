from __future__ import annotations

STATUS = {
    "unauthenticated": 401,
    "bad_request": 400,
    "no_challenge": 400,
    "bad_client_data": 400,
    "bad_authenticator_data": 400,
    "bad_key": 400,
    "weak_gesture": 400,
    "unknown_tx": 404,
    "tx_used": 409,
    "tx_expired": 410,
    "locked": 423,
    "unknown_credential": 403,
    "bad_signature": 401,
    "wrong_gesture": 401,
    "cloned_authenticator": 403,
}


class FourDError(Exception):
    def __init__(self, code: str, message: str | None = None, **extra):
        super().__init__(message or code)
        self.code = code
        self.message = message or code
        self.status = STATUS.get(code, 400)
        self.extra = extra

    def to_dict(self) -> dict:
        return {"ok": False, "error": self.code, "message": self.message, **self.extra}
