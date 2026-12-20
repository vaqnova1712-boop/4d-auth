"""Stores for 4D Auth. MemoryStore is for tests; SQLStore works with Postgres, MySQL and SQLite."""
from __future__ import annotations

import copy
import json
import threading
from typing import Any, Optional


class MemoryStore:
    """In-memory store for development and tests. Data is lost on restart."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reg: dict[str, dict] = {}
        self.creds: dict[str, dict] = {}
        self.secrets: dict[str, dict] = {}
        self.txs: dict[str, dict] = {}
        self.blocks: list[dict] = []

    def save_reg_challenge(self, user_id: str, challenge: str, expires_at: int) -> None:
        self.reg[user_id] = {"challenge": challenge, "expires_at": expires_at}

    def take_reg_challenge(self, user_id: str, challenge: str) -> Optional[dict]:
        with self._lock:
            c = self.reg.get(user_id)
            if not c or c["challenge"] != challenge:
                return None
            del self.reg[user_id]
            return c

    def list_credentials(self, user_id: str) -> list[dict]:
        return [copy.deepcopy(c) for c in self.creds.values() if c["user_id"] == user_id]

    def get_credential(self, cred_id: str) -> Optional[dict]:
        c = self.creds.get(cred_id)
        return copy.deepcopy(c) if c else None

    def save_credential(self, c: dict) -> None:
        self.creds[c["id"]] = copy.deepcopy(c)

    def update_sign_count(self, cred_id: str, n: int) -> None:
        if cred_id in self.creds:
            self.creds[cred_id]["sign_count"] = n

    def get_secret(self, user_id: str) -> Optional[dict]:
        s = self.secrets.get(user_id)
        return dict(s) if s else None

    def save_secret(self, user_id: str, hash_: str) -> None:
        self.secrets[user_id] = {"hash": hash_, "fails": 0, "locked_until": None}

    def set_secret_fails(self, user_id: str, fails: int, locked_until: Optional[int]) -> None:
        if user_id in self.secrets:
            self.secrets[user_id].update(fails=fails, locked_until=locked_until)

    def create_tx(self, tx: dict) -> None:
        self.txs[tx["id"]] = dict(tx)

    def get_tx(self, tx_id: str) -> Optional[dict]:
        t = self.txs.get(tx_id)
        return dict(t) if t else None

    def approve_tx(self, tx_id: str, data: dict) -> bool:
        with self._lock:
            t = self.txs.get(tx_id)
            if not t or t["status"] != "pending":
                return False
            t.update(data, status="approved")
            return True

    def last_block(self) -> Optional[dict]:
        return dict(self.blocks[-1]) if self.blocks else None

    def insert_block(self, b: dict) -> bool:
        with self._lock:
            if int(b["index"]) != len(self.blocks) + 1:
                return False
            self.blocks.append(dict(b))
            return True

    def list_blocks(self) -> list[dict]:
        return [dict(b) for b in self.blocks]


class SQLStore:
    """
    SQLAlchemy store. Same tables as sql/postgres.sql and the Laravel migration.

        from sqlalchemy import create_engine
        store = SQLStore(create_engine("postgresql+psycopg://..."))
        store.create_tables()   # once, or run sql/postgres.sql yourself
    """

    def __init__(self, engine: Any) -> None:
        from sqlalchemy import BigInteger, Column, Index, Integer, MetaData, String, Table, Text

        self.engine = engine
        self.md = md = MetaData()
        self.t_reg = Table("fourd_reg_challenges", md,
                           Column("user_id", String(255), primary_key=True),
                           Column("challenge", String(64), nullable=False),
                           Column("expires_at", BigInteger, nullable=False))
        self.t_cred = Table("fourd_credentials", md,
                            Column("id", String(512), primary_key=True),
                            Column("user_id", String(255), nullable=False),
                            Column("public_key", Text, nullable=False),
                            Column("alg", Integer, nullable=False),
                            Column("sign_count", BigInteger, nullable=False, default=0),
                            Column("transports", Text, nullable=False, default="[]"),
                            Column("created_at", BigInteger, nullable=False),
                            Index("fourd_credentials_user_id", "user_id"))
        self.t_secret = Table("fourd_secrets", md,
                              Column("user_id", String(255), primary_key=True),
                              Column("hash", Text, nullable=False),
                              Column("fails", Integer, nullable=False, default=0),
                              Column("locked_until", BigInteger, nullable=True))
        self.t_tx = Table("fourd_transactions", md,
                          Column("id", String(64), primary_key=True),
                          Column("user_id", String(255), nullable=False),
                          Column("payee", String(255), nullable=False),
                          Column("amount", BigInteger, nullable=False),
                          Column("currency", String(3), nullable=False),
                          Column("nonce", String(32), nullable=False),
                          Column("issued_at", BigInteger, nullable=False),
                          Column("expires_at", BigInteger, nullable=False),
                          Column("status", String(16), nullable=False, default="pending"),
                          Column("credential_id", String(512)),
                          Column("client_data_json", Text),
                          Column("authenticator_data", Text),
                          Column("signature", Text),
                          Column("approval_hash", String(64)),
                          Column("approved_at", BigInteger),
                          Index("fourd_transactions_user_id", "user_id"))
        self.t_block = Table("fourd_ledger", md,
                             Column("idx", BigInteger, primary_key=True, autoincrement=False),
                             Column("prev_hash", String(64), nullable=False),
                             Column("approval_hash", String(64), nullable=False),
                             Column("tx_id", String(64), nullable=False, unique=True),
                             Column("created_at", BigInteger, nullable=False),
                             Column("hash", String(64), nullable=False, unique=True))

    def create_tables(self) -> None:
        self.md.create_all(self.engine)

    # -- helpers --
    @staticmethod
    def _cred(r) -> Optional[dict]:
        if r is None:
            return None
        m = r._mapping
        try:
            transports = json.loads(m["transports"] or "[]")
        except ValueError:
            transports = []
        return {"id": m["id"], "user_id": m["user_id"], "public_key": m["public_key"], "alg": int(m["alg"]),
                "sign_count": int(m["sign_count"] or 0), "transports": transports, "created_at": int(m["created_at"])}

    @staticmethod
    def _tx(r) -> Optional[dict]:
        if r is None:
            return None
        m = dict(r._mapping)
        for k in ("amount", "issued_at", "expires_at"):
            m[k] = int(m[k])
        m["currency"] = m["currency"].strip()
        return m

    @staticmethod
    def _block(r) -> Optional[dict]:
        if r is None:
            return None
        m = r._mapping
        return {"index": int(m["idx"]), "prev_hash": m["prev_hash"], "approval_hash": m["approval_hash"],
                "tx_id": m["tx_id"], "created_at": int(m["created_at"]), "hash": m["hash"]}

    # -- store API --
    def save_reg_challenge(self, user_id: str, challenge: str, expires_at: int) -> None:
        with self.engine.begin() as c:
            c.execute(self.t_reg.delete().where(self.t_reg.c.user_id == user_id))
            c.execute(self.t_reg.insert().values(user_id=user_id, challenge=challenge, expires_at=expires_at))

    def take_reg_challenge(self, user_id: str, challenge: str) -> Optional[dict]:
        t = self.t_reg
        with self.engine.begin() as c:
            row = c.execute(t.select().where(t.c.user_id == user_id, t.c.challenge == challenge)).first()
            if row is None:
                return None
            res = c.execute(t.delete().where(t.c.user_id == user_id, t.c.challenge == challenge))
            if res.rowcount != 1:
                return None
            return {"challenge": row._mapping["challenge"], "expires_at": int(row._mapping["expires_at"])}

    def list_credentials(self, user_id: str) -> list[dict]:
        t = self.t_cred
        with self.engine.connect() as c:
            return [self._cred(r) for r in c.execute(t.select().where(t.c.user_id == user_id).order_by(t.c.created_at))]

    def get_credential(self, cred_id: str) -> Optional[dict]:
        with self.engine.connect() as c:
            return self._cred(c.execute(self.t_cred.select().where(self.t_cred.c.id == cred_id)).first())

    def save_credential(self, cr: dict) -> None:
        with self.engine.begin() as c:
            c.execute(self.t_cred.insert().values(id=cr["id"], user_id=cr["user_id"], public_key=cr["public_key"], alg=cr["alg"],
                                                  sign_count=cr["sign_count"], transports=json.dumps(cr.get("transports") or []),
                                                  created_at=cr["created_at"]))

    def update_sign_count(self, cred_id: str, n: int) -> None:
        with self.engine.begin() as c:
            c.execute(self.t_cred.update().where(self.t_cred.c.id == cred_id).values(sign_count=n))

    def get_secret(self, user_id: str) -> Optional[dict]:
        with self.engine.connect() as c:
            r = c.execute(self.t_secret.select().where(self.t_secret.c.user_id == user_id)).first()
        if r is None:
            return None
        m = r._mapping
        return {"hash": m["hash"], "fails": int(m["fails"]), "locked_until": int(m["locked_until"]) if m["locked_until"] is not None else None}

    def save_secret(self, user_id: str, hash_: str) -> None:
        with self.engine.begin() as c:
            c.execute(self.t_secret.delete().where(self.t_secret.c.user_id == user_id))
            c.execute(self.t_secret.insert().values(user_id=user_id, hash=hash_, fails=0, locked_until=None))

    def set_secret_fails(self, user_id: str, fails: int, locked_until: Optional[int]) -> None:
        with self.engine.begin() as c:
            c.execute(self.t_secret.update().where(self.t_secret.c.user_id == user_id).values(fails=fails, locked_until=locked_until))

    def create_tx(self, tx: dict) -> None:
        with self.engine.begin() as c:
            c.execute(self.t_tx.insert().values(**{k: tx[k] for k in ("id", "user_id", "payee", "amount", "currency", "nonce", "issued_at", "expires_at")}, status="pending"))

    def get_tx(self, tx_id: str) -> Optional[dict]:
        with self.engine.connect() as c:
            return self._tx(c.execute(self.t_tx.select().where(self.t_tx.c.id == tx_id)).first())

    def approve_tx(self, tx_id: str, data: dict) -> bool:
        t = self.t_tx
        with self.engine.begin() as c:
            res = c.execute(t.update().where(t.c.id == tx_id, t.c.status == "pending").values(status="approved", **data))
            return res.rowcount == 1

    def last_block(self) -> Optional[dict]:
        t = self.t_block
        with self.engine.connect() as c:
            return self._block(c.execute(t.select().order_by(t.c.idx.desc()).limit(1)).first())

    def insert_block(self, b: dict) -> bool:
        from sqlalchemy.exc import IntegrityError

        try:
            with self.engine.begin() as c:
                c.execute(self.t_block.insert().values(idx=b["index"], prev_hash=b["prev_hash"], approval_hash=b["approval_hash"],
                                                       tx_id=b["tx_id"], created_at=b["created_at"], hash=b["hash"]))
            return True
        except IntegrityError:
            return False

    def list_blocks(self) -> list[dict]:
        t = self.t_block
        with self.engine.connect() as c:
            return [self._block(r) for r in c.execute(t.select().order_by(t.c.idx))]
