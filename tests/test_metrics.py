from src.domain.models import IncidentInput, Severity
from src.engine import Orchestrator
from src.executors import DryRunExecutor
from src.security.guardrails import GuardrailEngine


def test_metrics_counts_and_mttr():
    s = Orchestrator(
        guardrails=GuardrailEngine(auto_approve_severities={"LOW"}),
        executor=DryRunExecutor(),
    )
    # 1 auto-aprovado (LOW) e contido
    low = s.ingest(IncidentInput(source_sensor="netsentinel", event_type="x", target_ip="203.0.113.1", severity=Severity.LOW))
    s.execute(low.incident_id, "sys")
    # 1 que aguarda aprovação (HIGH)
    s.ingest(IncidentInput(source_sensor="anzol", event_type="y", target_ip="203.0.113.2", severity=Severity.HIGH))
    # 1 bloqueado por política (IP protegido)
    s.ingest(IncidentInput(source_sensor="anzol", event_type="z", target_ip="127.0.0.1", severity=Severity.HIGH))

    m = s.metrics()
    assert m["total"] == 3
    assert m["by_sensor"] == {"netsentinel": 1, "anzol": 2}
    assert m["contained"] == 1 and m["blocked_by_policy"] == 1 and m["awaiting_approval"] == 1
    assert m["auto_approval_rate"] == round(1 / 3, 3)
    assert m["mttr_seconds"] is not None and m["mttr_seconds"] >= 0
    assert m["by_severity"]["LOW"] == 1 and m["by_severity"]["HIGH"] == 2


def test_metrics_empty():
    s = Orchestrator(guardrails=GuardrailEngine(), executor=DryRunExecutor())
    m = s.metrics()
    assert m["total"] == 0 and m["mttr_seconds"] is None and m["auto_approval_rate"] == 0.0
