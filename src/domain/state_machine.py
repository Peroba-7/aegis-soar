from __future__ import annotations

from datetime import UTC, datetime

from src.domain.models import IncidentRecord, IncidentState


class InvalidStateTransitionError(Exception):
    """Lançada quando se tenta forçar uma transição proibida na máquina de estados."""


ALLOWED_TRANSITIONS: dict[IncidentState, set[IncidentState]] = {
    IncidentState.RECEIVED: {IncidentState.EVALUATING_GUARDRAILS},
    IncidentState.EVALUATING_GUARDRAILS: {
        IncidentState.BLOCKED_BY_POLICY,
        IncidentState.AWAITING_APPROVAL,
        IncidentState.APPROVED,
    },
    IncidentState.AWAITING_APPROVAL: {
        IncidentState.APPROVED,
        IncidentState.REJECTED,
    },
    IncidentState.APPROVED: {IncidentState.EXECUTING},
    IncidentState.EXECUTING: {
        IncidentState.CONTAINED,
        IncidentState.FAILED,
    },
    IncidentState.CONTAINED: {IncidentState.ROLLED_BACK},
    IncidentState.BLOCKED_BY_POLICY: set(),
    IncidentState.REJECTED: set(),
    IncidentState.ROLLED_BACK: set(),
    IncidentState.FAILED: {IncidentState.AWAITING_APPROVAL},
}


def transition_incident(
    incident: IncidentRecord,
    next_state: IncidentState,
    actor: str = "system",
    note: str = "",
) -> IncidentRecord:
    allowed = ALLOWED_TRANSITIONS.get(incident.state, set())
    if next_state not in allowed:
        raise InvalidStateTransitionError(
            f"Transição inválida: {incident.state.value} -> {next_state.value}"
        )

    now = datetime.now(UTC)
    previous = incident.state
    incident.state = next_state
    incident.updated_at = now
    incident.history.append(
        {
            "timestamp": now.isoformat(),
            "from_state": previous.value,
            "to_state": next_state.value,
            "actor": actor,
            "note": note,
        }
    )
    return incident
