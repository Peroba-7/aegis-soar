from __future__ import annotations

from typing import Protocol

from src.domain.models import IncidentRecord


class IncidentRepository(Protocol):
    def get(self, incident_id: str) -> IncidentRecord | None: ...
    def save(self, incident: IncidentRecord) -> None: ...
    def all(self) -> list[IncidentRecord]: ...


class InMemoryRepository:
    """Guarda os incidentes só na memória (usado nos testes)."""

    def __init__(self) -> None:
        self._data: dict[str, IncidentRecord] = {}

    def get(self, incident_id: str) -> IncidentRecord | None:
        return self._data.get(incident_id)

    def save(self, incident: IncidentRecord) -> None:
        self._data[incident.incident_id] = incident

    def all(self) -> list[IncidentRecord]:
        return list(self._data.values())
