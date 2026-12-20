"""Replays a real passkey flow recorded from Chrome against the Node server.
Proves the Python package verifies the same bytes and produces the same hashes."""
import base64, json, os, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from fourd_auth import FourD, MemoryStore, SQLStore  # noqa: E402
from fourd_auth.core import _hash_gesture  # noqa: E402

V = json.load(open(os.path.join(os.path.dirname(__file__), "flow.json")))
USER = {"id": V["userId"], "name": "test@example.com"}
G = V["approve"]["gesture"]


def snake_tx(t):
    return {"id": t["id"], "user_id": t["userId"], "payee": t["payee"], "amount": t["amount"], "currency": t["currency"],
            "nonce": t["nonce"], "issued_at": t["issuedAt"], "expires_at": t["expiresAt"], "status": "pending"}


def snake_cred(c):
    return {"id": c["id"], "user_id": c["userId"], "public_key": c["publicKey"], "alg": c["alg"], "sign_count": 0,
            "transports": c.get("transports") or [], "created_at": c["createdAt"]}


def make(store_factory, **tx_changes):
    store = store_factory()
    tx = {**snake_tx(V["tx"]), **tx_changes}
    store.create_tx(tx)
    store.save_credential(snake_cred(V["credential"]))
    store.save_secret(USER["id"], _hash_gesture(G))
    f = FourD(rp_id=V["rpId"], origins=[V["origin"]], store=store, now=lambda: V["tx"]["issuedAt"] + 1000)
    return f, store


def sql_store():
    from sqlalchemy import create_engine
    s = SQLStore(create_engine("sqlite://"))
    s.create_tables()
    return s


class Flow(unittest.TestCase):
    stores = {"memory": MemoryStore, "sqlite": sql_store}

    def test_register_recorded_passkey(self):
        reg = V["register"]
        cd = json.loads(base64.urlsafe_b64decode(reg["credential"]["response"]["clientDataJSON"] + "=="))
        for name, factory in self.stores.items():
            store = factory()
            store.save_reg_challenge(USER["id"], cd["challenge"], 10**15)
            f = FourD(rp_id=V["rpId"], origins=[V["origin"]], store=store)
            status, out = f.handle("register-verify", USER, reg)
            self.assertEqual((status, out.get("ok")), (200, True), f"{name}: {out}")
            status, out = f.handle("register-verify", USER, reg)
            self.assertEqual(out.get("error"), "no_challenge", name)

    def test_approve_same_hash_as_node(self):
        for name, factory in self.stores.items():
            f, store = make(factory)
            status, out = f.handle("pay-approve", USER, V["approve"])
            self.assertEqual(status, 200, f"{name}: {out}")
            self.assertEqual(out["approvalHash"], V["expectedApprovalHash"], name)
            self.assertEqual(out["ledgerIndex"], 1)
            status, out = f.handle("pay-approve", USER, V["approve"])
            self.assertEqual(out["error"], "tx_used", name)
            self.assertEqual(f.verify_ledger(), {"ok": True, "blocks": 1, "bad": []})
            if name == "memory":
                store.txs[V["tx"]["id"]]["amount"] *= 100
                self.assertEqual(f.verify_ledger()["bad"], [1])

    def test_changed_amount_or_payee_fails(self):
        for change in ({"amount": V["tx"]["amount"] * 10}, {"payee": "Attacker"}):
            f, _ = make(MemoryStore, **change)
            status, out = f.handle("pay-approve", USER, V["approve"])
            self.assertEqual(out["error"], "bad_client_data", change)

    def test_wrong_gesture_and_lockout(self):
        f, _ = make(MemoryStore)
        body = {**V["approve"], "gesture": "4dkey-v1|RXW+,P1.1,P5.0,RYW-,P7.3,RXY-"}
        errs = [f.handle("pay-approve", USER, body)[1]["error"] for _ in range(5)]
        self.assertEqual(errs, ["wrong_gesture"] * 4 + ["locked"])
        self.assertEqual(f.handle("pay-approve", USER, V["approve"])[1]["error"], "locked")

    def test_bad_signature_and_other_user(self):
        f, _ = make(MemoryStore)
        sig = V["approve"]["credential"]["response"]["signature"]
        bad = json.loads(json.dumps(V["approve"]))
        bad["credential"]["response"]["signature"] = sig[:-4] + ("AAAA" if not sig.endswith("AAAA") else "BBBB")
        self.assertEqual(f.handle("pay-approve", USER, bad)[1]["error"], "bad_signature")
        self.assertEqual(f.handle("pay-approve", {"id": "someone-else"}, V["approve"])[1]["error"], "unknown_tx")
        self.assertEqual(f.handle("pay-approve", None, V["approve"])[1]["error"], "unauthenticated")

    def test_expired(self):
        store = MemoryStore()
        store.create_tx(snake_tx(V["tx"]))
        store.save_credential(snake_cred(V["credential"]))
        store.save_secret(USER["id"], _hash_gesture(G))
        f = FourD(rp_id=V["rpId"], origins=[V["origin"]], store=store, now=lambda: V["tx"]["expiresAt"] + 1)
        self.assertEqual(f.handle("pay-approve", USER, V["approve"])[1]["error"], "tx_expired")

    def test_wrong_origin_and_rp(self):
        store = MemoryStore()
        store.create_tx(snake_tx(V["tx"]))
        store.save_credential(snake_cred(V["credential"]))
        store.save_secret(USER["id"], _hash_gesture(G))
        f = FourD(rp_id=V["rpId"], origins=["https://evil.example"], store=store, now=lambda: V["tx"]["issuedAt"])
        self.assertEqual(f.handle("pay-approve", USER, V["approve"])[1]["error"], "bad_client_data")
        f = FourD(rp_id="evil.example", origins=[V["origin"]], store=store, now=lambda: V["tx"]["issuedAt"])
        self.assertEqual(f.handle("pay-approve", USER, V["approve"])[1]["error"], "bad_authenticator_data")

    def test_challenge_endpoint_and_fastapi(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from fourd_auth.fastapi import fourd_router
        f, _ = make(MemoryStore)
        app = FastAPI()
        app.include_router(fourd_router(f, lambda: USER), prefix="/api/4d")
        c = TestClient(app)
        r = c.post("/api/4d/pay-challenge", json={"payee": "Rahul Sharma", "amount": 500000})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(len(r.json()["poseSeed"]), 64)
        self.assertEqual(r.json()["publicKey"]["allowCredentials"][0]["id"], V["credential"]["id"])
        r = c.post("/api/4d/pay-challenge", json={"payee": "x", "amount": 10.5})
        self.assertEqual(r.json()["error"], "bad_request")
        r = c.post("/api/4d/pay-approve", json=V["approve"])
        self.assertEqual(r.status_code, 200, r.text)
        r = c.post("/api/4d/nope", json={})
        self.assertEqual(r.status_code, 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
