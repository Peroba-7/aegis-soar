from concurrent.futures import ThreadPoolExecutor

from src.domain.models import IncidentInput, IncidentState, Severity


def alert(ip="203.0.113.50", severity=Severity.HIGH, event="port_scan", sensor="netsentinel"):
    return IncidentInput(source_sensor=sensor, event_type=event, target_ip=ip, severity=severity)


def test_same_ip_is_merged(soar):
    a = soar.ingest(alert())
    b = soar.ingest(alert(sensor="anzol", event="honeypot_ssh_brute"))
    assert a.incident_id == b.incident_id
    assert b.occurrences == 2 and b.last_seen_at is not None
    assert len(soar.list()) == 1
    dup = soar.ledger.entries[-1]
    assert dup["event"] == "INCIDENT_DUPLICATE"
    assert dup["payload"]["source_sensor"] == "anzol"
    assert soar.ledger.verify_integrity()[0]


def test_merge_keeps_state_and_contained_stays_contained(soar):
    inc = soar.ingest(alert())
    soar.approve(inc.incident_id, "ana")
    soar.execute(inc.incident_id, "ana")
    again = soar.ingest(alert())
    assert again.incident_id == inc.incident_id
    assert again.state is IncidentState.CONTAINED  # não bloqueia de novo


def test_severity_escalates_but_never_drops(soar):
    inc = soar.ingest(alert(severity=Severity.MEDIUM))
    soar.ingest(alert(severity=Severity.CRITICAL))
    assert soar.get(inc.incident_id).severity is Severity.CRITICAL
    assert soar.ledger.entries[-1]["payload"]["escalated_from"] == "MEDIUM"
    soar.ingest(alert(severity=Severity.LOW))
    assert soar.get(inc.incident_id).severity is Severity.CRITICAL


def test_closed_incident_allows_new_one(soar):
    first = soar.ingest(alert())
    soar.reject(first.incident_id, "ana")
    second = soar.ingest(alert())
    assert second.incident_id != first.incident_id
    assert second.occurrences == 1


def test_rolled_back_allows_new_one(soar):
    first = soar.ingest(alert())
    soar.approve(first.incident_id, "ana")
    soar.execute(first.incident_id, "ana")
    soar.rollback(first.incident_id, "ana")
    assert soar.ingest(alert()).incident_id != first.incident_id


def test_different_ips_are_separate(soar):
    assert soar.ingest(alert("203.0.113.1")).incident_id != soar.ingest(alert("203.0.113.2")).incident_id


def test_concurrent_alerts_create_single_incident(soar):
    with ThreadPoolExecutor(8) as pool:
        ids = set(pool.map(lambda _: soar.ingest(alert()).incident_id, range(40)))
    assert len(ids) == 1
    assert soar.list()[0].occurrences == 40


def test_api_status_codes(client):
    body = {"source_sensor": "netsentinel", "event_type": "port_scan", "target_ip": "203.0.113.77"}
    r1 = client.post("/api/incidents", json=body)
    r2 = client.post("/api/incidents", json=body)
    assert r1.status_code == 201 and r2.status_code == 200
    assert r2.json()["incident_id"] == r1.json()["incident_id"]
    assert r2.json()["occurrences"] == 2
