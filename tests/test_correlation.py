from src.domain.models import IncidentInput, Severity
from src.engine import Orchestrator
from src.executors import DryRunExecutor
from src.security.guardrails import GuardrailEngine


def soar():
    return Orchestrator(guardrails=GuardrailEngine(), executor=DryRunExecutor())


def alert(ip, event="port_scan", cve=None, severity=Severity.HIGH):
    return IncidentInput(source_sensor="s", event_type=event, target_ip=ip, severity=severity, cve=cve)


def test_same_event_different_ips_correlate():
    s = soar()
    a = s.ingest(alert("203.0.113.1"))
    b = s.ingest(alert("203.0.113.2"))
    assert a.correlation is None                 # primeiro não tem par ainda
    assert b.correlation and b.correlation["count"] == 2
    assert "203.0.113.1" in b.correlation["related_ips"]
    assert "INCIDENT_CORRELATED" in [e["event"] for e in s.ledger.entries]


def test_correlation_grows_with_a_third_ip():
    s = soar()
    s.ingest(alert("203.0.113.1"))
    s.ingest(alert("203.0.113.2"))
    c = s.ingest(alert("203.0.113.3"))
    assert c.correlation["count"] == 3


def test_different_events_do_not_correlate():
    s = soar()
    s.ingest(alert("203.0.113.1", event="port_scan"))
    b = s.ingest(alert("203.0.113.2", event="phishing"))
    assert b.correlation is None


def test_same_ip_is_dedup_not_correlation():
    s = soar()
    a = s.ingest(alert("203.0.113.1"))
    b = s.ingest(alert("203.0.113.1"))      # mesmo IP -> dedup
    assert a.incident_id == b.incident_id
    assert b.occurrences == 2


def test_window_excludes_old_closed_incidents():
    s = Orchestrator(guardrails=GuardrailEngine(), executor=DryRunExecutor(),
                     correlation_window_seconds=0)   # janela zero
    first = s.ingest(alert("203.0.113.1"))
    s.reject(first.incident_id, "ana")               # fecha e fica "velho"
    b = s.ingest(alert("203.0.113.2"))
    assert b.correlation is None                      # fora da janela e já fechado
