from __future__ import annotations

from src.domain.models import IncidentRecord


class DryRunExecutor:
    """Simula as ações de contenção. Não altera nenhum firewall ou host real."""

    def apply(self, incident: IncidentRecord) -> str:
        return (
            f"[DRY-RUN] {incident.recommended_action.value} aplicado a "
            f"{incident.target_ip} por {incident.ttl_seconds}s"
        )

    def revert(self, incident: IncidentRecord) -> str:
        return f"[DRY-RUN] {incident.recommended_action.value} removido de {incident.target_ip}"
