"""Alertas e aprovação pelo Telegram.

Quando um incidente entra em AWAITING_APPROVAL, o Aegis manda uma mensagem ao
analista com botões Aprovar/Rejeitar. As respostas chegam por long-polling
(getUpdates), sem precisar de servidor público. Só o chat configurado pode agir,
e cada decisão é registrada na auditoria como 'telegram:<nome>'.

Tudo é tolerante a falha: se o Telegram não responder, o incidente segue pelo
dashboard normalmente. Desligado por padrão (ligado em config/settings.yaml).
"""
from __future__ import annotations

import html
import logging
from typing import Any

import httpx

from src.domain.models import IncidentRecord, Severity

log = logging.getLogger("aegis.telegram")

SEVERITY_EMOJI = {"LOW": "⚪", "MEDIUM": "🟡", "HIGH": "🟠", "CRITICAL": "🔴"}


def format_alert(incident: IncidentRecord) -> str:
    """Mensagem HTML curta com o essencial para decidir."""
    sev = incident.severity.value
    lines = [
        f"{SEVERITY_EMOJI.get(sev, '⚠️')} <b>Incidente aguardando aprovação</b>",
        f"<code>{html.escape(incident.incident_id)}</code>",
        f"Severidade: <b>{sev}</b>",
        f"IP: <code>{html.escape(incident.target_ip)}</code>",
        f"Evento: {html.escape(incident.event_type)} · sensor {html.escape(incident.source_sensor)}",
    ]
    if incident.domain:
        # Domínio "desarmado" (golpe[.]com) para ninguém abrir sem querer pelo Telegram.
        lines.append(f"Domínio: <code>{html.escape(incident.domain.replace('.', '[.]'))}</code>")
    e = incident.enrichment or {}
    if e.get("known_exploited"):
        tag = "explorada ativamente (KEV)"
        if e.get("kev_ransomware"):
            tag += " · ransomware"
        lines.append(f"🧨 {html.escape(e.get('cve') or '')}: {tag}")
    elif e.get("cve"):
        lines.append(f"CVE: {html.escape(e['cve'])}")
    r = incident.reputation or {}
    if r.get("listed"):
        lines.append(f"☠️ Reputação: {html.escape('; '.join(r.get('labels') or []))}")
    d = incident.domain_reputation or {}
    if d.get("listed"):
        lines.append(f"🎣 Domínio: {html.escape(d.get('label') or 'listado')}")
    if incident.correlation and incident.correlation.get("count", 0) >= 2:
        lines.append(f"🔗 Campanha: {incident.correlation['count']} IPs")
    if incident.occurrences > 1:
        lines.append(f"Visto {incident.occurrences} vezes")
    return "\n".join(lines)


class TelegramNotifier:
    def __init__(
        self,
        bot_token: str,
        chat_id: str,
        alert_min_severity: str = "HIGH",
        client: httpx.Client | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.bot_token = bot_token
        self.chat_id = str(chat_id)
        self.min_rank = Severity(alert_min_severity).rank
        self._base = f"https://api.telegram.org/bot{bot_token}"
        self._client = client or httpx.Client(timeout=timeout)
        self._offset = 0

    @property
    def enabled(self) -> bool:
        return bool(self.bot_token and self.chat_id)

    # ---------- chamadas à API ----------
    def _call(self, method: str, payload: dict[str, Any]) -> dict[str, Any] | None:
        try:
            resp = self._client.post(f"{self._base}/{method}", json=payload)
            resp.raise_for_status()
            return resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            log.warning("Telegram %s falhou: %s", method, type(exc).__name__)
            return None

    # ---------- alerta de saída ----------
    def incident_awaiting(self, incident: IncidentRecord) -> dict[str, Any] | None:
        """Chamado pelo orquestrador quando um incidente passa a aguardar aprovação."""
        if not self.enabled or incident.severity.rank < self.min_rank:
            return None
        keyboard = {
            "inline_keyboard": [[
                {"text": "✅ Aprovar", "callback_data": f"approve:{incident.incident_id}"},
                {"text": "⛔ Rejeitar", "callback_data": f"reject:{incident.incident_id}"},
            ]]
        }
        return self._call("sendMessage", {
            "chat_id": self.chat_id, "text": format_alert(incident),
            "parse_mode": "HTML", "reply_markup": keyboard,
        })

    # ---------- recebimento (long-polling) ----------
    def get_updates(self, long_poll_seconds: int = 25) -> list[dict[str, Any]]:
        try:
            resp = self._client.get(
                f"{self._base}/getUpdates",
                params={"offset": self._offset, "timeout": long_poll_seconds,
                        "allowed_updates": '["callback_query"]'},
                timeout=long_poll_seconds + 10,
            )
            resp.raise_for_status()
            updates = resp.json().get("result", [])
        except (httpx.HTTPError, ValueError):
            return []
        if updates:
            self._offset = updates[-1]["update_id"] + 1
        return updates

    def process_updates(self, updates: list[dict[str, Any]], orchestrator: Any) -> list[str]:
        """Aplica os cliques de Aprovar/Rejeitar que vierem do chat autorizado."""
        from src.domain.state_machine import InvalidStateTransitionError
        from src.engine import IncidentNotFoundError

        done: list[str] = []
        for update in updates:
            cq = update.get("callback_query")
            if not cq:
                continue
            msg = cq.get("message") or {}
            chat = str((msg.get("chat") or {}).get("id", ""))
            if chat != self.chat_id:  # só o chat configurado pode agir
                self._call("answerCallbackQuery", {"callback_query_id": cq["id"], "text": "Não autorizado"})
                continue
            action, _, incident_id = (cq.get("data") or "").partition(":")
            actor = "telegram:" + ((cq.get("from") or {}).get("first_name") or "?")
            try:
                if action == "approve":
                    orchestrator.approve(incident_id, actor, "aprovado via Telegram")
                    result = "✅ Aprovado"
                elif action == "reject":
                    orchestrator.reject(incident_id, actor, "rejeitado via Telegram")
                    result = "⛔ Rejeitado"
                else:
                    continue
            except (InvalidStateTransitionError, IncidentNotFoundError):
                result = "já processado"
            self._call("answerCallbackQuery", {"callback_query_id": cq["id"], "text": result})
            self._call("editMessageText", {
                "chat_id": chat, "message_id": msg.get("message_id"),
                "text": f"{msg.get('text', '')}\n\n→ {result} por {actor}",
            })
            done.append(f"{incident_id}:{result}")
        return done
