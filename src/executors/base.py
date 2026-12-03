from __future__ import annotations

from typing import Protocol

from src.domain.models import IncidentRecord


class ExecutorError(Exception):
    """Falha ao aplicar ou reverter uma ação de contenção."""


class Executor(Protocol):
    def apply(self, incident: IncidentRecord) -> str: ...
    def revert(self, incident: IncidentRecord) -> str: ...
