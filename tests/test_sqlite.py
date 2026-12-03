from fastapi.testclient import TestClient

from src.api.main import create_app
from src.config import Settings
from src.domain.models import IncidentInput, IncidentState
from src.engine import Orchestrator
from src.executors import DryRunExecutor
from src.security.guardrails import GuardrailEngine
from src.storage import SQLiteStore


def make(db):
    store = SQLiteStore(db)
    return Orchestrator(GuardrailEngine(), DryRunExecutor(), ledger=store.ledger(), repository=store), store


def test_incidents_and_audit_survive_restart(tmp_path):
    db = tmp_path / "aegis.db"
    soar, store = make(db)
    inc = soar.ingest(IncidentInput(source_sensor="a", event_type="x", target_ip="203.0.113.3"))
    soar.approve(inc.incident_id, "ana")
    soar.execute(inc.incident_id, "ana")
    store.close()

    # "reinicia" o servidor
    soar2, store2 = make(db)
    again = soar2.get(inc.incident_id)
    assert again.state is IncidentState.CONTAINED
    assert again.approved_by == "ana"
    assert len(again.history) == 5
    assert len(soar2.ledger.entries) == 6
    assert soar2.ledger.verify_integrity()[0]

    # a cadeia continua de onde parou
    soar2.rollback(inc.incident_id, "ana")
    assert soar2.ledger.verify_integrity()[0]
    store2.close()


def test_tampering_in_database_is_detected(tmp_path):
    db = tmp_path / "aegis.db"
    soar, store = make(db)
    soar.ingest(IncidentInput(source_sensor="a", event_type="x", target_ip="203.0.113.4"))
    store._conn.execute("UPDATE audit_log SET event = 'FAKE' WHERE idx = 0")
    store._conn.commit()
    store.close()

    soar2, store2 = make(db)
    ok, msg = soar2.ledger.verify_integrity()
    assert not ok and "índice 0" in msg
    store2.close()


def test_api_with_sqlite(tmp_path):
    db = str(tmp_path / "api.db")
    with TestClient(create_app(Settings(database=db))) as c:
        iid = c.post("/api/incidents", json={"source_sensor": "a", "event_type": "x", "target_ip": "203.0.113.8"}).json()["incident_id"]
        assert c.get("/api/health").json()["storage"] == "sqlite"
    with TestClient(create_app(Settings(database=db))) as c:
        assert c.get(f"/api/incidents/{iid}").json()["state"] == "AWAITING_APPROVAL"
