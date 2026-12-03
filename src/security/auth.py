"""Chaves de API com papéis. Só o hash SHA-256 de cada chave é guardado."""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum
from pathlib import Path


class Role(str, Enum):
    SENSOR = "sensor"    # só envia incidentes
    VIEWER = "viewer"    # só consulta
    ANALYST = "analyst"  # consulta, envia, aprova, executa e faz rollback


@dataclass(frozen=True)
class Principal:
    name: str
    role: Role


SCHEMA = """
CREATE TABLE IF NOT EXISTS api_keys (
    key_hash   TEXT PRIMARY KEY,
    prefix     TEXT NOT NULL,
    name       TEXT NOT NULL,
    role       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used  TEXT,
    revoked    INTEGER NOT NULL DEFAULT 0
);
"""

TOKEN_PREFIX = "aegis_"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class KeyStore:
    def __init__(self, path: str | Path = ":memory:") -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def create(self, name: str, role: Role | str) -> str:
        """Cria uma chave e devolve o valor em texto. Ele não pode ser recuperado depois."""
        role = Role(role)
        name = name.strip()
        if not name:
            raise ValueError("O nome da chave não pode ser vazio")
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        with self._lock:
            self._conn.execute(
                "INSERT INTO api_keys (key_hash, prefix, name, role, created_at) VALUES (?, ?, ?, ?, ?)",
                (_hash(token), token[:12], name, role.value, datetime.now(UTC).isoformat()),
            )
            self._conn.commit()
        return token

    def authenticate(self, token: str | None) -> Principal | None:
        if not token or not token.startswith(TOKEN_PREFIX):
            return None
        key_hash = _hash(token)
        with self._lock:
            row = self._conn.execute(
                "SELECT name, role FROM api_keys WHERE key_hash = ? AND revoked = 0", (key_hash,)
            ).fetchone()
            if row is None:
                return None
            self._conn.execute(
                "UPDATE api_keys SET last_used = ? WHERE key_hash = ?",
                (datetime.now(UTC).isoformat(), key_hash),
            )
            self._conn.commit()
        return Principal(name=row[0], role=Role(row[1]))

    def revoke(self, prefix_or_name: str) -> int:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE api_keys SET revoked = 1 WHERE (prefix = ? OR name = ?) AND revoked = 0",
                (prefix_or_name, prefix_or_name),
            )
            self._conn.commit()
        return cur.rowcount

    def list(self) -> list[dict[str, str | int | None]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT prefix, name, role, created_at, last_used, revoked FROM api_keys ORDER BY created_at"
            ).fetchall()
        keys = ["prefix", "name", "role", "created_at", "last_used", "revoked"]
        return [dict(zip(keys, r, strict=True)) for r in rows]

    def count_active(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM api_keys WHERE revoked = 0").fetchone()[0]

    def close(self) -> None:
        self._conn.close()
