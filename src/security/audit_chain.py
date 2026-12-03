from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any


class AuditLedger:
    def __init__(self) -> None:
        self._entries: list[dict[str, Any]] = []

    @staticmethod
    def _compute_hash(index: int, timestamp: str, event: str, payload: dict[str, Any], prev_hash: str) -> str:
        raw = json.dumps(
            {
                "index": index,
                "timestamp": timestamp,
                "event": event,
                "payload": payload,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def record(self, event: str, payload: dict[str, Any]) -> dict[str, Any]:
        index = len(self._entries)
        timestamp = datetime.now(UTC).isoformat()
        prev_hash = self._entries[-1]["hash"] if self._entries else "0" * 64
        entry_hash = self._compute_hash(index, timestamp, event, payload, prev_hash)

        entry = {
            "index": index,
            "timestamp": timestamp,
            "event": event,
            "payload": payload,
            "prev_hash": prev_hash,
            "hash": entry_hash,
        }
        self._entries.append(entry)
        return entry

    def verify_integrity(self) -> tuple[bool, str]:
        for i, entry in enumerate(self._entries):
            expected_prev = self._entries[i - 1]["hash"] if i > 0 else "0" * 64
            if entry["prev_hash"] != expected_prev:
                return False, f"Quebra de encadeamento no índice {i}: prev_hash divergente."

            recalculated = self._compute_hash(
                entry["index"],
                entry["timestamp"],
                entry["event"],
                entry["payload"],
                entry["prev_hash"],
            )
            if entry["hash"] != recalculated:
                return False, f"Adulteração detetada no índice {i}: hash inválido."

        return True, f"Cadeia íntegra ({len(self._entries)} registos verificados)."

    @property
    def entries(self) -> list[dict[str, Any]]:
        return list(self._entries)
