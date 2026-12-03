from datetime import UTC, datetime, timedelta

import pytest

from src.domain.models import ActionType, IncidentInput, IncidentState
from src.domain.state_machine import InvalidStateTransitionError
from src.engine import IncidentNotFoundError


def test_full_flow(soar):
    inc = soar.ingest(IncidentInput(source_sensor="anzol", event_type="x", target_ip="203.0.113.9"))
    assert inc.state is IncidentState.AWAITING_APPROVAL
    soar.approve(inc.incident_id, "ana")
    soar.execute(inc.incident_id, "ana")
    assert inc.state is IncidentState.CONTAINED and "DRY-RUN" in inc.execution_output
    soar.rollback(inc.incident_id, "ana")
    assert inc.state is IncidentState.ROLLED_BACK
    assert soar.ledger.verify_integrity()[0]


def test_protected_target_blocked(soar):
    inc = soar.ingest(IncidentInput(source_sensor="orbit", event_type="x", target_ip="127.0.0.1"))
    assert inc.state is IncidentState.BLOCKED_BY_POLICY


def test_playbook_fills_defaults(soar):
    inc = soar.ingest(IncidentInput(source_sensor="orbit", event_type="c2_beacon", target_ip="203.0.113.7"))
    assert inc.recommended_action is ActionType.QUARANTINE_HOST
    assert inc.ttl_seconds == 86400


def test_explicit_values_override_playbook(soar):
    inc = soar.ingest(IncidentInput(
        source_sensor="orbit", event_type="c2_beacon", target_ip="203.0.113.7",
        recommended_action=ActionType.RATE_LIMIT, ttl_seconds=120,
    ))
    assert inc.recommended_action is ActionType.RATE_LIMIT and inc.ttl_seconds == 120


def test_rollback_requires_contained(soar):
    inc = soar.ingest(IncidentInput(source_sensor="a", event_type="x", target_ip="203.0.113.1"))
    with pytest.raises(InvalidStateTransitionError):
        soar.rollback(inc.incident_id, "ana")


def test_ttl_expiry_rolls_back(soar):
    inc = soar.ingest(IncidentInput(source_sensor="a", event_type="x", target_ip="203.0.113.2"))
    soar.approve(inc.incident_id, "ana")
    soar.execute(inc.incident_id, "ana")
    inc.rollback_at = datetime.now(UTC) - timedelta(seconds=1)
    assert soar.expire_due() == [inc.incident_id]
    assert inc.state is IncidentState.ROLLED_BACK


def test_unknown_incident(soar):
    with pytest.raises(IncidentNotFoundError):
        soar.get("INC-NOPE")
