import pytest
from fastapi.testclient import TestClient

from src.api.main import create_app
from src.config import Settings
from src.security.auth import KeyStore, Role

INC = {"source_sensor": "netsentinel", "event_type": "port_scan", "target_ip": "203.0.113.50"}


@pytest.fixture
def secured(tmp_path):
    app = create_app(Settings(database=str(tmp_path / "a.db"), auth_enabled=True))
    keys = app.state.keys
    tokens = {
        "ana": keys.create("ana", "analyst"),
        "vera": keys.create("vera", "viewer"),
        "netsentinel": keys.create("netsentinel", "sensor"),
    }
    client = TestClient(app)

    def h(name):
        return {"Authorization": f"Bearer {tokens[name]}"}

    return client, h, keys


def test_keystore_hashes_and_revokes():
    ks = KeyStore()
    token = ks.create("ana", Role.ANALYST)
    assert token.startswith("aegis_")
    assert all(token not in str(v) for k in ks.list() for v in k.values())  # só o hash fica salvo
    assert ks.authenticate(token).name == "ana"
    assert ks.authenticate("aegis_errada") is None
    assert ks.revoke("ana") == 1
    assert ks.authenticate(token) is None


def test_invalid_role_and_empty_name():
    ks = KeyStore()
    with pytest.raises(ValueError):
        ks.create("x", "admin")
    with pytest.raises(ValueError):
        ks.create("  ", "viewer")


def test_public_routes_stay_open(secured):
    c, _, _ = secured
    assert c.get("/").status_code == 200
    assert c.get("/api/health").json()["auth"] is True


def test_requires_key(secured):
    c, _, _ = secured
    assert c.get("/api/incidents").status_code == 401
    assert c.post("/api/incidents", json=INC).status_code == 401
    assert c.get("/api/incidents", headers={"Authorization": "Bearer aegis_falsa"}).status_code == 401


def test_roles(secured):
    c, h, _ = secured
    iid = c.post("/api/incidents", json=INC, headers=h("netsentinel")).json()["incident_id"]
    # sensor: só envia
    assert c.get("/api/incidents", headers=h("netsentinel")).status_code == 403
    # viewer: só lê
    assert c.get("/api/incidents", headers=h("vera")).status_code == 200
    assert c.post("/api/incidents", json=INC, headers=h("vera")).status_code == 403
    assert c.post(f"/api/incidents/{iid}/approve", json={}, headers=h("vera")).status_code == 403
    # analyst: tudo
    assert c.post(f"/api/incidents/{iid}/approve", json={}, headers=h("ana")).status_code == 200


def test_audit_uses_real_identity(secured):
    c, h, _ = secured
    iid = c.post("/api/incidents", json=INC, headers=h("netsentinel")).json()["incident_id"]
    # mesmo mandando outro nome no corpo, vale o dono da chave
    inc = c.post(f"/api/incidents/{iid}/approve", json={"actor": "chefe"}, headers=h("ana")).json()
    assert inc["approved_by"] == "ana"
    entries = c.get("/api/audit", headers=h("ana")).json()["entries"]
    assert entries[0]["payload"]["reported_by"] == "netsentinel"
    assert entries[-1]["payload"]["actor"] == "ana"


def test_revoked_key_stops_immediately(secured):
    c, h, keys = secured
    assert c.get("/api/me", headers=h("vera")).json() == {"name": "vera", "role": "viewer", "auth": True}
    keys.revoke("vera")
    assert c.get("/api/me", headers=h("vera")).status_code == 401
