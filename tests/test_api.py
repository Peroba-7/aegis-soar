def test_dashboard_and_static(client):
    assert client.get("/").status_code == 200
    assert client.get("/static/js/app.js").status_code == 200
    assert client.get("/static/css/style.css").status_code == 200


def test_api_flow(client):
    r = client.post("/api/incidents", json={"source_sensor": "netsentinel", "event_type": "port_scan", "target_ip": "203.0.113.50"})
    assert r.status_code == 201
    inc = r.json()
    assert inc["state"] == "AWAITING_APPROVAL" and inc["recommended_action"] == "RATE_LIMIT"
    iid = inc["incident_id"]
    for action, state in [("approve", "APPROVED"), ("execute", "CONTAINED"), ("rollback", "ROLLED_BACK")]:
        assert client.post(f"/api/incidents/{iid}/{action}", json={}).json()["state"] == state
    assert client.get("/api/audit").json()["intact"] is True


def test_api_errors(client):
    assert client.get("/api/incidents/INC-NOPE").status_code == 404
    iid = client.post("/api/incidents", json={"source_sensor": "a", "event_type": "x", "target_ip": "127.0.0.1"}).json()["incident_id"]
    assert client.post(f"/api/incidents/{iid}/approve", json={}).status_code == 409
    assert client.post("/api/incidents", json={"source_sensor": "a", "event_type": "x", "target_ip": "1.2.3.4", "ttl_seconds": 5}).status_code == 422
