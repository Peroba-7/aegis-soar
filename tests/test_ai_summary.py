import json

import httpx
import pytest
from fastapi.testclient import TestClient

from src.ai import OllamaSummarizer, SummaryUnavailableError
from src.ai.summarizer import incident_facts
from src.api.main import create_app
from src.config import Settings
from src.domain.models import IncidentInput, IncidentState, Severity
from src.engine import Orchestrator
from src.engine.orchestrator import SummaryDisabledError
from src.executors import DryRunExecutor
from src.security.guardrails import GuardrailEngine

ANSWER = "Resumo: varredura de portas.\nRisco: alto - CVE explorada.\nSugestão: aprovar o bloqueio."


def ollama(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/api/tags":
        return httpx.Response(200, json={"models": [{"name": "qwen2.5:7b"}]})
    body = json.loads(request.content)
    assert body["stream"] is False and body["model"] == "qwen2.5:7b"
    return httpx.Response(200, json={"message": {"role": "assistant", "content": ANSWER}})


def summarizer(handler=ollama, model="qwen2.5:7b"):
    return OllamaSummarizer("http://ollama.test", model, client=httpx.Client(transport=httpx.MockTransport(handler)))


def make_soar(s=None):
    return Orchestrator(guardrails=GuardrailEngine(protected_cidrs=[]), executor=DryRunExecutor(), summarizer=s)


def alert():
    return IncidentInput(source_sensor="netsentinel", event_type="port_scan",
                         target_ip="203.0.113.90", severity=Severity.HIGH)


def test_summary_is_saved_and_audited():
    soar = make_soar(summarizer())
    inc = soar.ingest(alert())
    out = soar.summarize(inc.incident_id, "ana")
    assert out.ai_summary["text"] == ANSWER
    assert out.ai_summary["model"] == "qwen2.5:7b"
    last = soar.ledger.entries[-1]
    assert last["event"] == "AI_SUMMARY" and last["payload"]["requested_by"] == "ana"
    assert last["payload"]["sha256"] == out.ai_summary["sha256"]
    assert soar.ledger.verify_integrity()[0]


def test_summary_never_changes_state():
    soar = make_soar(summarizer())
    inc = soar.ingest(alert())
    assert soar.summarize(inc.incident_id, "ana").state is IncidentState.AWAITING_APPROVAL


def test_prompt_only_carries_incident_facts():
    soar = make_soar()
    facts = incident_facts(soar.ingest(alert()))
    assert facts["ip"] == "203.0.113.90" and facts["severidade"] == "HIGH"
    assert "history" not in facts


def test_disabled_raises():
    soar = make_soar()
    inc = soar.ingest(alert())
    with pytest.raises(SummaryDisabledError):
        soar.summarize(inc.incident_id, "ana")


def test_ollama_offline_gives_clear_error():
    def down(request):
        raise httpx.ConnectError("recusado")
    soar = make_soar(summarizer(down))
    inc = soar.ingest(alert())
    with pytest.raises(SummaryUnavailableError, match="Ollama não respondeu"):
        soar.summarize(inc.incident_id, "ana")
    assert soar.get(inc.incident_id).ai_summary is None


def test_missing_model_tells_how_to_pull():
    s = summarizer(lambda r: httpx.Response(404, json={"error": "model not found"}), model="llama3.2")
    with pytest.raises(SummaryUnavailableError, match="ollama pull llama3.2"):
        s.summarize(make_soar().ingest(alert()))


def test_status_reports_model():
    assert summarizer().status() == {"online": True, "model": "qwen2.5:7b", "model_available": True}
    assert summarizer(model="outro").status()["model_available"] is False


def test_api_summary_endpoint(monkeypatch):
    app = create_app(Settings())
    app.state.soar.summarizer = summarizer()
    client = TestClient(app)
    inc = client.post("/api/incidents", json={"source_sensor": "x", "event_type": "port_scan",
                                             "target_ip": "203.0.113.91"}).json()
    r = client.post(f"/api/incidents/{inc['incident_id']}/summary", json={})
    assert r.status_code == 200 and r.json()["ai_summary"]["text"] == ANSWER
    assert client.get("/api/ai/status").json()["model_available"] is True


def test_api_summary_disabled_is_409():
    client = TestClient(create_app(Settings()))
    inc = client.post("/api/incidents", json={"source_sensor": "x", "event_type": "port_scan",
                                             "target_ip": "203.0.113.92"}).json()
    assert client.post(f"/api/incidents/{inc['incident_id']}/summary", json={}).status_code == 409
    assert client.get("/api/ai/status").json() == {"enabled": False}


def test_settings_env_overrides_ollama_url(tmp_path, monkeypatch):
    from src.config import load_settings
    cfg = tmp_path / "s.yaml"
    cfg.write_text("ai:\n  enabled: true\n  model: llama3.2\n  ollama_url: http://localhost:11434\n", encoding="utf-8")
    monkeypatch.setenv("AEGIS_OLLAMA_URL", "http://host.docker.internal:11434")
    s = load_settings(cfg)
    assert s.ai_enabled and s.ai_model == "llama3.2"
    assert s.ai_ollama_url == "http://host.docker.internal:11434"


def test_ollama_error_detail_is_shown():
    s = summarizer(lambda r: httpx.Response(500, json={"error": "model requires more system memory"}))
    with pytest.raises(SummaryUnavailableError, match="requires more system memory"):
        s.summarize(make_soar().ingest(alert()))


def test_num_gpu_zero_forces_cpu():
    seen = {}

    def spy(request):
        seen.update(json.loads(request.content)["options"])
        return ollama(request)

    s = OllamaSummarizer("http://ollama.test", "qwen2.5:7b", num_gpu=0,
                         client=httpx.Client(transport=httpx.MockTransport(spy)))
    s.summarize(make_soar().ingest(alert()))
    assert seen["num_gpu"] == 0


def test_num_gpu_omitted_by_default():
    seen = {}

    def spy(request):
        seen.update(json.loads(request.content)["options"])
        return ollama(request)

    summarizer(spy).summarize(make_soar().ingest(alert()))
    assert "num_gpu" not in seen
