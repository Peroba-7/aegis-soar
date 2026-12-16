"""Resumo de incidente por IA local (Ollama).

O modelo roda na própria máquina do analista: nenhum dado do incidente sai
para a internet. A IA só RESUME e SUGERE; quem decide continua sendo o humano,
e o Aegis nunca executa nada com base na resposta dela.

Para reduzir "alucinação", o prompt passa só fatos do incidente (sem o histórico
livre) e pede para não inventar nada além deles. Cada resumo vai para a
auditoria com o modelo usado e o hash do texto.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

import httpx

from src.domain.models import IncidentRecord

SYSTEM_PROMPT = (
    "Você é um assistente de um analista de SOC. Responda em português do Brasil, "
    "em no máximo 90 palavras, exatamente neste formato:\n"
    "Resumo: <1-2 frases sobre o que aconteceu>\n"
    "Risco: <baixo|médio|alto|crítico> - <motivo curto>\n"
    "Sugestão: <próximo passo para o analista>\n"
    "Use APENAS os fatos do JSON recebido. Se algo não estiver nos fatos, não invente. "
    "Você só sugere: a decisão é sempre do analista humano."
)


class SummaryUnavailableError(Exception):
    """Ollama fora do ar, modelo ausente ou resposta inválida."""


def incident_facts(incident: IncidentRecord) -> dict[str, Any]:
    """Só os fatos relevantes, em formato estável (sem texto livre de terceiros)."""
    e = incident.enrichment or {}
    r = incident.reputation or {}
    d = incident.domain_reputation or {}
    c = incident.correlation or {}
    return {
        "id": incident.incident_id,
        "evento": incident.event_type,
        "sensor": incident.source_sensor,
        "ip": incident.target_ip,
        "severidade": incident.severity.value,
        "estado": incident.state.value,
        "acao_recomendada": incident.recommended_action.value,
        "ocorrencias": incident.occurrences,
        "cve": e.get("cve"),
        "cve_explorada_ativamente_kev": e.get("known_exploited"),
        "cve_ligada_a_ransomware": e.get("kev_ransomware"),
        "epss": e.get("epss_score"),
        "reputacao_ip": r.get("labels") or None,
        "dominio": incident.domain,
        "dominio_listado_phishing": d.get("listed") if d else None,
        "campanha_ips_relacionados": c.get("count"),
        "guardrails": incident.guardrail_reason,
    }


class OllamaSummarizer:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        model: str = "qwen2.5:7b",
        timeout: float = 60.0,
        client: httpx.Client | None = None,
        num_gpu: int | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        # 0 = roda só no processador (útil quando a placa de vídeo é antiga e trava).
        self.num_gpu = num_gpu
        self._client = client or httpx.Client(timeout=timeout)

    def status(self) -> dict[str, Any]:
        """O Ollama responde e o modelo configurado está baixado?"""
        try:
            resp = self._client.get(f"{self.base_url}/api/tags", timeout=3.0)
            resp.raise_for_status()
            names = {m.get("name", "") for m in resp.json().get("models", [])}
        except (httpx.HTTPError, ValueError):
            return {"online": False, "model": self.model, "model_available": False}
        available = self.model in names or f"{self.model}:latest" in names
        return {"online": True, "model": self.model, "model_available": available}

    def summarize(self, incident: IncidentRecord) -> dict[str, Any]:
        options: dict[str, Any] = {"temperature": 0.2}
        if self.num_gpu is not None:
            options["num_gpu"] = self.num_gpu
        payload = {
            "model": self.model,
            "stream": False,
            "options": options,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(incident_facts(incident), ensure_ascii=False)},
            ],
        }
        try:
            resp = self._client.post(f"{self.base_url}/api/chat", json=payload)
        except httpx.HTTPError as exc:
            raise SummaryUnavailableError(
                f"Ollama não respondeu em {self.base_url}. Ele está aberto?") from exc
        if resp.status_code == 404:
            raise SummaryUnavailableError(
                f"Modelo '{self.model}' não encontrado. Rode: ollama pull {self.model}")
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("error") or resp.text
            except ValueError:
                detail = resp.text
            raise SummaryUnavailableError(
                f"O Ollama falhou ao rodar '{self.model}' (HTTP {resp.status_code}): {str(detail)[:300]}")
        try:
            resp.raise_for_status()
            text = (resp.json().get("message") or {}).get("content", "").strip()
        except (httpx.HTTPError, ValueError) as exc:
            raise SummaryUnavailableError(f"Resposta inválida do Ollama: {exc}") from exc
        if not text:
            raise SummaryUnavailableError("O modelo devolveu uma resposta vazia")
        return {
            "text": text,
            "model": self.model,
            "generated_at": datetime.now(UTC).isoformat(),
            "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
            "disclaimer": "Sugestão gerada por IA local; a decisão é do analista.",
        }
