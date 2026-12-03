import httpx

from src.domain.models import IncidentInput, IncidentState, Severity
from src.engine import Orchestrator
from src.executors import DryRunExecutor
from src.notifications.telegram import TelegramNotifier, format_alert
from src.security.guardrails import GuardrailEngine

CHAT = "123456"


class Recorder:
    """MockTransport que grava as chamadas e responde como o Telegram."""

    def __init__(self, updates=None):
        self.calls = []
        self._updates = updates or []

    def handler(self, request: httpx.Request) -> httpx.Response:
        method = request.url.path.split("/")[-1]
        body = {}
        if request.content:
            import json
            body = json.loads(request.content)
        self.calls.append((method, body, dict(request.url.params)))
        if method == "getUpdates":
            u, self._updates = self._updates, []   # entrega uma vez
            return httpx.Response(200, json={"ok": True, "result": u})
        return httpx.Response(200, json={"ok": True, "result": {"message_id": 1}})


def make_notifier(rec, min_sev="HIGH"):
    client = httpx.Client(transport=httpx.MockTransport(rec.handler))
    return TelegramNotifier("tok", CHAT, min_sev, client=client)


def incident(sev=Severity.HIGH, state=IncidentState.AWAITING_APPROVAL):
    inc = IncidentInput(source_sensor="s", event_type="port_scan", target_ip="203.0.113.9", severity=sev)
    from src.domain.models import IncidentRecord
    return IncidentRecord(**inc.model_dump(exclude={"metadata"}), state=state)


def callback(data, incident_id, chat=CHAT, name="Ana"):
    return {"update_id": 10, "callback_query": {
        "id": "cb1", "from": {"first_name": name}, "data": f"{data}:{incident_id}",
        "message": {"message_id": 5, "text": "alerta", "chat": {"id": int(chat)}},
    }}


# ---------- alerta de saída ----------
def test_alert_sent_for_high_incident():
    rec = Recorder()
    make_notifier(rec).incident_awaiting(incident(Severity.HIGH))
    methods = [m for m, *_ in rec.calls]
    assert methods == ["sendMessage"]
    _, body, _ = rec.calls[0]
    assert body["chat_id"] == CHAT
    assert "Aprovar" in str(body["reply_markup"])


def test_alert_skipped_below_min_severity():
    rec = Recorder()
    make_notifier(rec, min_sev="CRITICAL").incident_awaiting(incident(Severity.HIGH))
    assert rec.calls == []


def test_alert_includes_kev_and_campaign():
    inc = incident(Severity.CRITICAL)
    inc.enrichment = {"cve": "CVE-2021-44228", "known_exploited": True, "kev_ransomware": True}
    inc.correlation = {"key": "port_scan", "count": 3, "related_ips": ["a", "b"]}
    text = format_alert(inc)
    assert "KEV" in text and "ransomware" in text and "Campanha: 3" in text


# ---------- aprovação pelo chat ----------
def test_approve_via_callback_changes_state():
    soar = Orchestrator(guardrails=GuardrailEngine(), executor=DryRunExecutor())
    inc = soar.ingest(IncidentInput(source_sensor="s", event_type="x", target_ip="203.0.113.1"))
    assert inc.state is IncidentState.AWAITING_APPROVAL
    rec = Recorder()
    notifier = make_notifier(rec)
    notifier.process_updates([callback("approve", inc.incident_id, name="Eduardo")], soar)
    assert soar.get(inc.incident_id).state is IncidentState.APPROVED
    assert soar.get(inc.incident_id).approved_by == "telegram:Eduardo"
    assert "answerCallbackQuery" in [m for m, *_ in rec.calls]


def test_reject_via_callback():
    soar = Orchestrator(guardrails=GuardrailEngine(), executor=DryRunExecutor())
    inc = soar.ingest(IncidentInput(source_sensor="s", event_type="x", target_ip="203.0.113.2"))
    make_notifier(Recorder()).process_updates([callback("reject", inc.incident_id)], soar)
    assert soar.get(inc.incident_id).state is IncidentState.REJECTED


def test_unauthorized_chat_is_ignored():
    soar = Orchestrator(guardrails=GuardrailEngine(), executor=DryRunExecutor())
    inc = soar.ingest(IncidentInput(source_sensor="s", event_type="x", target_ip="203.0.113.3"))
    rec = Recorder()
    make_notifier(rec).process_updates([callback("approve", inc.incident_id, chat="999999")], soar)
    assert soar.get(inc.incident_id).state is IncidentState.AWAITING_APPROVAL   # não mudou
    assert rec.calls[0][1]["text"] == "Não autorizado"


def test_already_processed_is_graceful():
    soar = Orchestrator(guardrails=GuardrailEngine(), executor=DryRunExecutor())
    inc = soar.ingest(IncidentInput(source_sensor="s", event_type="x", target_ip="203.0.113.4"))
    soar.approve(inc.incident_id, "ana")        # já aprovado
    rec = Recorder()
    make_notifier(rec).process_updates([callback("approve", inc.incident_id)], soar)
    # responde "já processado" sem quebrar
    assert any(c[1].get("text") == "já processado" for c in rec.calls if c[0] == "answerCallbackQuery")


def test_orchestrator_alerter_hook_fires_on_awaiting():
    rec = Recorder()
    notifier = make_notifier(rec)
    soar = Orchestrator(guardrails=GuardrailEngine(), executor=DryRunExecutor(), alerter=notifier)
    soar.ingest(IncidentInput(source_sensor="s", event_type="x", target_ip="203.0.113.5", severity=Severity.HIGH))
    assert "sendMessage" in [m for m, *_ in rec.calls]


def test_disabled_notifier_without_token():
    n = TelegramNotifier("", "", client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"ok": True}))))
    assert n.enabled is False
    assert n.incident_awaiting(incident()) is None
