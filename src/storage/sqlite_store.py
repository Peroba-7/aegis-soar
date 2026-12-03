"""Persistência em SQLite para incidentes e para a cadeia de auditoria."""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from src.domain.models import IncidentRecord
from src.security.audit_chain import AuditLedger

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    state       TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    data        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    idx       INTEGER PRIMARY KEY,
    timestamp TEXT NOT NULL,
    event     TEXT NOT NULL,
    payload   TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
);
"""


class SQLiteStore:
    """Repositório de incidentes em SQLite. Também cria o ledger de auditoria persistente."""

    def __init__(self, path: str | Path) -> None:
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(path), check_same_thread=False)
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    # ---------- incidentes ----------
    def get(self, incident_id: str) -> IncidentRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT data FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
        return IncidentRecord.model_validate_json(row[0]) if row else None

    def save(self, incident: IncidentRecord) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO incidents (incident_id, state, created_at, data) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(incident_id) DO UPDATE SET state = excluded.state, data = excluded.data",
                (
                    incident.incident_id,
                    incident.state.value,
                    incident.created_at.isoformat(),
                    incident.model_dump_json(),
                ),
            )
            self._conn.commit()

    def all(self) -> list[IncidentRecord]:
        with self._lock:
            rows = self._conn.execute("SELECT data FROM incidents").fetchall()
        return [IncidentRecord.model_validate_json(r[0]) for r in rows]

    # ---------- auditoria ----------
    def ledger(self) -> PersistentAuditLedger:
        return PersistentAuditLedger(self)

    def _load_audit(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT idx, timestamp, event, payload, prev_hash, hash FROM audit_log ORDER BY idx"
            ).fetchall()
        return [
            {"index": r[0], "timestamp": r[1], "event": r[2], "payload": json.loads(r[3]),
             "prev_hash": r[4], "hash": r[5]}
            for r in rows
        ]

    def _append_audit(self, e: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit_log (idx, timestamp, event, payload, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?)",
                (e["index"], e["timestamp"], e["event"],
                 json.dumps(e["payload"], ensure_ascii=False, sort_keys=True), e["prev_hash"], e["hash"]),
            )
            self._conn.commit()

    def close(self) -> None:
        self._conn.close()


class PersistentAuditLedger(AuditLedger):
    """AuditLedger que recarrega a cadeia do SQLite e grava cada novo registro."""

    def __init__(self, store: SQLiteStore) -> None:
        super().__init__()
        self._store = store
        self._entries = store._load_audit()

    def record(self, event: str, payload: dict[str, Any]) -> dict[str, Any]:
        entry = super().record(event, payload)
        self._store._append_audit(entry)
        return entry
