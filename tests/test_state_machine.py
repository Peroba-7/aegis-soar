import pytest

from src.domain.models import ActionType, IncidentRecord, IncidentState, Severity
from src.domain.state_machine import InvalidStateTransitionError, transition_incident


def make_incident() -> IncidentRecord:
    return IncidentRecord(
        source_sensor="netsentinel", event_type="port_scan", target_ip="203.0.113.5",
        severity=Severity.HIGH, recommended_action=ActionType.BLOCK_IP_TEMP, ttl_seconds=600,
    )


def test_valid_transition_records_history():
    inc = transition_incident(make_incident(), IncidentState.EVALUATING_GUARDRAILS, actor="t")
    assert inc.state is IncidentState.EVALUATING_GUARDRAILS
    assert inc.history[-1]["from_state"] == "RECEIVED"
    assert inc.history[-1]["actor"] == "t"


def test_invalid_transition_raises():
    with pytest.raises(InvalidStateTransitionError):
        transition_incident(make_incident(), IncidentState.EXECUTING)


def test_terminal_state_cannot_move():
    inc = make_incident()
    transition_incident(inc, IncidentState.EVALUATING_GUARDRAILS)
    transition_incident(inc, IncidentState.BLOCKED_BY_POLICY)
    with pytest.raises(InvalidStateTransitionError):
        transition_incident(inc, IncidentState.APPROVED)
