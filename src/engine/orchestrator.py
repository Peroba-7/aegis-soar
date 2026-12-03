"""Motor do SOAR: liga guardrails, playbooks, máquina de estados, executor e auditoria."""
from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta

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


class IncidentNotFoundError(Exception):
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
        epss_high_threshold: float = 0.5,
        epss_medium_threshold: float = 0.1,
    ) -> None:
        self.guardrails = guardrails
        self.executor = executor
        self.ledger = ledger or AuditLedger()
        self.playbooks = playbooks or {}
        self.intel = intel
        self.epss_high_threshold = epss_high_threshold
        self.epss_medium_threshold = epss_medium_threshold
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

    # ---------- interno ----------
    def _move(self, incident: IncidentRecord, state: IncidentState, actor: str, note: str = "") -> None:
        transition_incident(incident, state, actor=actor, note=note)
        self.ledger.record(
            "STATE_CHANGE",
            {"incident_id": incident.incident_id, "to": state.value, "actor": actor, "note": note},
        )
