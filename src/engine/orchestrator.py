"""Motor do SOAR: liga guardrails, playbooks, máquina de estados, executor e auditoria."""
from __future__ import annotations

import logging
import threading
from datetime import UTC, datetime, timedelta
from typing import Any

from src.domain.models import (
    ACTIVE_STATES,
    IncidentInput,
    IncidentRecord,
    IncidentState,
)
from src.domain.state_machine import InvalidStateTransitionError, transition_incident
from src.engine.playbooks import Playbook
from src.enrichment import ThreatIntel
from src.enrichment.threat_intel import find_cve
from src.executors import Executor, ExecutorError
from src.security.audit_chain import AuditLedger
from src.security.guardrails import GuardrailEngine
from src.storage.repository import IncidentRepository, InMemoryRepository

log = logging.getLogger("aegis.engine")


class IncidentNotFoundError(Exception):
    pass


class SummaryDisabledError(Exception):
    pass


class Orchestrator:
    def __init__(
        self,
        guardrails: GuardrailEngine,
        executor: Executor,
        ledger: AuditLedger | None = None,
        playbooks: dict[str, Playbook] | None = None,
        repository: IncidentRepository | None = None,
        intel: ThreatIntel | None = None,
        alerter: Any = None,
        reputation: Any = None,
        domain_reputation: Any = None,
        summarizer: Any = None,
        epss_high_threshold: float = 0.5,
        epss_medium_threshold: float = 0.1,
        correlation_window_seconds: float = 3600.0,
    ) -> None:
        self.guardrails = guardrails
        self.executor = executor
        self.ledger = ledger or AuditLedger()
        self.playbooks = playbooks or {}
        self.intel = intel
        self.alerter = alerter
        self.reputation = reputation
        self.domain_reputation = domain_reputation
        self.summarizer = summarizer
        self.epss_high_threshold = epss_high_threshold
        self.epss_medium_threshold = epss_medium_threshold
        self.correlation_window = correlation_window_seconds
        self.repo: IncidentRepository = repository or InMemoryRepository()
        # Evita que dois alertas simultâneos do mesmo IP abram dois incidentes.
        self._ingest_lock = threading.Lock()

    # ---------- consulta ----------
    def get(self, incident_id: str) -> IncidentRecord:
        incident = self.repo.get(incident_id)
        if incident is None:
            raise IncidentNotFoundError(f"Incidente {incident_id} não encontrado")
        return incident

    def list(self) -> list[IncidentRecord]:
        self.expire_due()
        return sorted(self.repo.all(), key=lambda i: i.created_at, reverse=True)

    def metrics(self) -> dict[str, Any]:
        """Resumo para o painel: contagens, MTTR e sinais de ameaça."""
        incidents = self.repo.all()
        by_state: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        by_sensor: dict[str, int] = {}
        mttrs: list[float] = []
        kev = auto = 0
        seen_campaigns: set[str] = set()
        for i in incidents:
            by_state[i.state.value] = by_state.get(i.state.value, 0) + 1
            by_severity[i.severity.value] = by_severity.get(i.severity.value, 0) + 1
            by_sensor[i.source_sensor] = by_sensor.get(i.source_sensor, 0) + 1
            if i.enrichment and i.enrichment.get("known_exploited"):
                kev += 1
            if i.correlation and i.correlation.get("count", 0) >= 2:
                seen_campaigns.add(i.correlation["key"])
            # auto-aprovado = guardrails aprovou sem passar por aguardando aprovação
            states = [h["to_state"] for h in i.history]
            if "APPROVED" in states and "AWAITING_APPROVAL" not in states:
                auto += 1
            # MTTR: do recebimento até a primeira contenção
            contained = next((h for h in i.history if h["to_state"] == "CONTAINED"), None)
            if contained:
                dt = datetime.fromisoformat(contained["timestamp"]) - i.created_at
                mttrs.append(dt.total_seconds())
        total = len(incidents)
        return {
            "total": total,
            "by_state": by_state,
            "by_severity": by_severity,
            "by_sensor": by_sensor,
            "contained": by_state.get("CONTAINED", 0),
            "blocked_by_policy": by_state.get("BLOCKED_BY_POLICY", 0),
            "awaiting_approval": by_state.get("AWAITING_APPROVAL", 0),
            "kev_count": kev,
            "campaigns": len(seen_campaigns),
            "auto_approval_rate": round(auto / total, 3) if total else 0.0,
            "mttr_seconds": round(sum(mttrs) / len(mttrs), 1) if mttrs else None,
        }

    # ---------- fluxo ----------
    def find_active(self, target_ip: str) -> IncidentRecord | None:
        ip = target_ip.strip()
        for incident in self.repo.all():
            if incident.target_ip.strip() == ip and incident.state in ACTIVE_STATES:
                return incident
        return None

    def ingest(self, data: IncidentInput, reported_by: str = "sensor") -> IncidentRecord:
        with self._ingest_lock:
            existing = self.find_active(data.target_ip)
            if existing is not None:
                return self._merge(existing, data, reported_by)
            return self._create(data, reported_by)

    def _merge(self, incident: IncidentRecord, data: IncidentInput, reported_by: str) -> IncidentRecord:
        now = datetime.now(UTC)
        incident.occurrences += 1
        incident.last_seen_at = now
        incident.updated_at = now
        escalated_from = None
        if data.severity.rank > incident.severity.rank:
            escalated_from = incident.severity.value
            incident.severity = data.severity
        self.repo.save(incident)
        self.ledger.record(
            "INCIDENT_DUPLICATE",
            {
                "incident_id": incident.incident_id,
                "occurrences": incident.occurrences,
                "source_sensor": data.source_sensor,
                "event_type": data.event_type,
                "severity": data.severity.value,
                "escalated_from": escalated_from,
                "reported_by": reported_by,
            },
        )
        return incident

    def _create(self, data: IncidentInput, reported_by: str) -> IncidentRecord:
        fields = data.model_dump(exclude={"metadata"})
        playbook = self.playbooks.get(data.event_type)
        if playbook:
            # O playbook só preenche o que o sensor não especificou.
            if "recommended_action" not in data.model_fields_set:
                fields["recommended_action"] = playbook.action
            if "ttl_seconds" not in data.model_fields_set:
                fields["ttl_seconds"] = playbook.ttl_seconds

        incident = IncidentRecord(**fields)
        self.repo.save(incident)
        self.ledger.record(
            "INCIDENT_RECEIVED",
            {
                "incident_id": incident.incident_id,
                **data.model_dump(mode="json"),
                "playbook": playbook.event_type if playbook else None,
                "reported_by": reported_by,
            },
        )

        # Inteligência de ameaça (KEV/EPSS) pode escalar a severidade antes dos guardrails.
        self._enrich(incident, data)
        # Reputação do IP em listas públicas (consulta local, em cache).
        self._check_reputation(incident)
        # Reputação do domínio (Destroylist), se o sensor informou um domínio.
        self._check_domain_reputation(incident)
        # Correlação: este incidente faz parte de uma campanha maior?
        self._correlate(incident)

        self._move(incident, IncidentState.EVALUATING_GUARDRAILS, "guardrails")
        verdict = self.guardrails.evaluate(incident.target_ip, incident.severity.value)
        incident.guardrail_reason = verdict.reason
        if not verdict.allowed:
            self._move(incident, IncidentState.BLOCKED_BY_POLICY, "guardrails", verdict.reason)
        elif verdict.requires_human_approval:
            self._move(incident, IncidentState.AWAITING_APPROVAL, "guardrails", verdict.reason)
        else:
            self._move(incident, IncidentState.APPROVED, "guardrails", verdict.reason)
        self.repo.save(incident)
        if self.alerter and incident.state is IncidentState.AWAITING_APPROVAL:
            try:
                self.alerter.incident_awaiting(incident)
            except Exception:  # um alerta nunca pode derrubar a ingestão
                log.exception("Falha ao enviar alerta de aprovação")
        return incident

    def approve(self, incident_id: str, actor: str, note: str = "") -> IncidentRecord:
        incident = self.get(incident_id)
        self._move(incident, IncidentState.APPROVED, actor, note)
        incident.approved_by = actor
        self.repo.save(incident)
        return incident

    def reject(self, incident_id: str, actor: str, note: str = "") -> IncidentRecord:
        incident = self.get(incident_id)
        self._move(incident, IncidentState.REJECTED, actor, note)
        self.repo.save(incident)
        return incident

    def execute(self, incident_id: str, actor: str) -> IncidentRecord:
        incident = self.get(incident_id)
        self._move(incident, IncidentState.EXECUTING, actor)
        try:
            output = self.executor.apply(incident)
        except ExecutorError as exc:
            incident.execution_output = f"Falha: {exc}"
            self._move(incident, IncidentState.FAILED, "executor", str(exc))
            self.repo.save(incident)
            return incident
        incident.execution_output = output
        incident.rollback_at = datetime.now(UTC) + timedelta(seconds=incident.ttl_seconds)
        self._move(incident, IncidentState.CONTAINED, "executor", output)
        self.repo.save(incident)
        return incident

    def rollback(self, incident_id: str, actor: str, note: str = "") -> IncidentRecord:
        incident = self.get(incident_id)
        if incident.state is not IncidentState.CONTAINED:
            raise InvalidStateTransitionError(
                f"Transição inválida: {incident.state.value} -> {IncidentState.ROLLED_BACK.value}"
            )
        output = self.executor.revert(incident)
        self._move(incident, IncidentState.ROLLED_BACK, actor, note or output)
        incident.execution_output = output
        self.repo.save(incident)
        return incident

    def summarize(self, incident_id: str, actor: str) -> IncidentRecord:
        """Pede à IA local um resumo + sugestão. Só informa: não muda o estado."""
        if self.summarizer is None:
            raise SummaryDisabledError("Resumo por IA está desligado (seção 'ai' do settings.yaml)")
        result = self.summarizer.summarize(self.get(incident_id))
        incident = self.get(incident_id)  # relê: o estado pode ter mudado durante a geração
        incident.ai_summary = result
        self.repo.save(incident)
        self.ledger.record(
            "AI_SUMMARY",
            {"incident_id": incident_id, "model": result["model"], "sha256": result["sha256"],
             "requested_by": actor},
        )
        return incident

    def expire_due(self) -> list[str]:
        """Reverte automaticamente contenções cujo TTL já expirou."""
        now = datetime.now(UTC)
        expired = [
            i.incident_id
            for i in self.repo.all()
            if i.state == IncidentState.CONTAINED and i.rollback_at and i.rollback_at <= now
        ]
        for incident_id in expired:
            self.rollback(incident_id, "ttl-scheduler", "TTL expirado: rollback automático")
        return expired

    def _enrich(self, incident: IncidentRecord, data: IncidentInput) -> None:
        """Consulta KEV/EPSS por CVE e escala a severidade se a ameaça for explorada."""
        if self.intel is None:
            return
        cve = find_cve(data.cve, str(data.metadata.get("cve", "")), data.event_type)
        if not cve:
            return
        result = self.intel.enrich(cve)
        incident.cve = result.cve
        incident.enrichment = result.as_dict()
        self.ledger.record("INCIDENT_ENRICHED", {"incident_id": incident.incident_id, **result.as_dict()})
        floor = result.suggested_floor(self.epss_high_threshold, self.epss_medium_threshold)
        if floor and floor.rank > incident.severity.rank:
            before = incident.severity.value
            incident.severity = floor
            self.ledger.record(
                "SEVERITY_ESCALATED",
                {"incident_id": incident.incident_id, "from": before, "to": floor.value,
                 "reason": result.note},
            )

    def _check_reputation(self, incident: IncidentRecord) -> None:
        """Marca o IP se ele consta em listas públicas e aplica um piso conservador."""
        if self.reputation is None:
            return
        try:
            rep = self.reputation.check(incident.target_ip)
        except Exception:  # reputação nunca pode derrubar a ingestão
            log.exception("Falha ao consultar reputação de IP")
            return
        if not rep.public:
            return
        incident.reputation = rep.as_dict()
        self.ledger.record("IP_REPUTATION", {"incident_id": incident.incident_id, **rep.as_dict()})
        floor = self.reputation.floor_for(rep)
        if floor and floor.rank > incident.severity.rank:
            before = incident.severity.value
            incident.severity = floor
            self.ledger.record(
                "SEVERITY_ESCALATED",
                {"incident_id": incident.incident_id, "from": before, "to": floor.value,
                 "reason": rep.note},
            )

    def _check_domain_reputation(self, incident: IncidentRecord) -> None:
        """Marca o domínio se ele consta na Destroylist e aplica um piso conservador."""
        if self.domain_reputation is None or not incident.domain:
            return
        try:
            rep = self.domain_reputation.check(incident.domain)
        except Exception:  # reputação nunca pode derrubar a ingestão
            log.exception("Falha ao consultar reputação de domínio")
            return
        incident.domain_reputation = rep.as_dict()
        self.ledger.record("DOMAIN_REPUTATION", {"incident_id": incident.incident_id, **rep.as_dict()})
        floor = self.domain_reputation.floor if rep.listed else None
        if floor and floor.rank > incident.severity.rank:
            before = incident.severity.value
            incident.severity = floor
            self.ledger.record(
                "SEVERITY_ESCALATED",
                {"incident_id": incident.incident_id, "from": before, "to": floor.value,
                 "reason": rep.note},
            )

    def _correlate(self, incident: IncidentRecord) -> None:
        """Agrupa incidentes que parecem a mesma campanha: mesma CVE, ou mesmo
        tipo de evento de IPs diferentes numa janela recente."""
        key = incident.cve or incident.event_type
        now = datetime.now(UTC)
        related: set[str] = set()
        for other in self.repo.all():
            if other.incident_id == incident.incident_id:
                continue
            if (other.cve or other.event_type) != key:
                continue
            recent = other.state in ACTIVE_STATES or (now - other.updated_at).total_seconds() <= self.correlation_window
            if recent and other.target_ip.strip() != incident.target_ip.strip():
                related.add(other.target_ip.strip())
        if not related:
            return
        count = len(related) + 1
        incident.correlation = {"key": key, "related_ips": sorted(related), "count": count}
        self.ledger.record(
            "INCIDENT_CORRELATED",
            {"incident_id": incident.incident_id, "key": key, "count": count,
             "related_ips": sorted(related)},
        )

    # ---------- interno ----------
    def _move(self, incident: IncidentRecord, state: IncidentState, actor: str, note: str = "") -> None:
        transition_incident(incident, state, actor=actor, note=note)
        self.ledger.record(
            "STATE_CHANGE",
            {"incident_id": incident.incident_id, "to": state.value, "actor": actor, "note": note},
        )
