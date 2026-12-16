from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")


def normalize_domain(value: str | None) -> str | None:
    """Deixa o domínio num formato só: minúsculo, sem esquema, porta, caminho ou ponto final.

    Aceita também a forma "desarmada" usada em relatórios (golpe[.]com).
    Retorna None se não parecer um domínio (inclusive se for um IP).
    """
    if not value:
        return None
    text = str(value).strip().lower().replace("[.]", ".").replace("(.)", ".")
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text)   # http://, hxxps://
    text = re.split(r"[/?#]", text, maxsplit=1)[0]
    text = text.rsplit("@", 1)[-1].split(":", 1)[0].strip(".")
    if text.startswith("*."):
        text = text[2:]
    try:
        ipaddress.ip_address(text)
        return None
    except ValueError:
        pass
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return text if _DOMAIN_RE.match(text) else None


class IncidentState(str, Enum):
    RECEIVED = "RECEIVED"
    EVALUATING_GUARDRAILS = "EVALUATING_GUARDRAILS"
    BLOCKED_BY_POLICY = "BLOCKED_BY_POLICY"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXECUTING = "EXECUTING"
    CONTAINED = "CONTAINED"
    ROLLED_BACK = "ROLLED_BACK"
    FAILED = "FAILED"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return list(Severity).index(self)


# Estados em que o incidente ainda está "vivo": um novo alerta para o mesmo IP
# é somado a ele em vez de abrir outro incidente.
ACTIVE_STATES = frozenset({
    IncidentState.RECEIVED,
    IncidentState.EVALUATING_GUARDRAILS,
    IncidentState.AWAITING_APPROVAL,
    IncidentState.APPROVED,
    IncidentState.EXECUTING,
    IncidentState.CONTAINED,
    IncidentState.FAILED,
})


class ActionType(str, Enum):
    BLOCK_IP_TEMP = "BLOCK_IP_TEMP"
    QUARANTINE_HOST = "QUARANTINE_HOST"
    RATE_LIMIT = "RATE_LIMIT"


class IncidentInput(BaseModel):
    source_sensor: str = Field(..., examples=["netsentinel", "anzol", "orbit"])
    event_type: str = Field(..., examples=["port_scan", "honeypot_ssh_brute", "c2_beacon"])
    target_ip: str = Field(..., description="IP suspeito alvo da contenção")
    severity: Severity = Severity.HIGH
    recommended_action: ActionType = ActionType.BLOCK_IP_TEMP
    ttl_seconds: int = Field(default=1800, ge=60, le=86400)
    cve: str | None = Field(default=None, examples=["CVE-2021-44228"])
    domain: str | None = Field(default=None, description="Domínio envolvido (ex.: phishing)",
                               examples=["login-banco-seguro.com"])
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("target_ip")
    @classmethod
    def _valid_ip(cls, value: str) -> str:
        try:
            ipaddress.ip_address(value.strip())
        except ValueError as exc:
            raise ValueError(f"Endereço IP inválido: '{value}'") from exc
        return value.strip()

    @field_validator("domain")
    @classmethod
    def _valid_domain(cls, value: str | None) -> str | None:
        if value is None or not str(value).strip():
            return None
        domain = normalize_domain(value)
        if domain is None:
            raise ValueError(f"Domínio inválido: '{value}'")
        return domain


class IncidentRecord(BaseModel):
    incident_id: str = Field(default_factory=lambda: f"INC-{uuid4().hex[:8].upper()}")
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    source_sensor: str
    event_type: str
    target_ip: str
    severity: Severity
    recommended_action: ActionType
    ttl_seconds: int
    state: IncidentState = IncidentState.RECEIVED
    guardrail_reason: str | None = None
    approved_by: str | None = None
    execution_output: str | None = None
    rollback_at: datetime | None = None
    occurrences: int = 1
    last_seen_at: datetime | None = None
    cve: str | None = None
    domain: str | None = None
    enrichment: dict[str, Any] | None = None
    correlation: dict[str, Any] | None = None
    reputation: dict[str, Any] | None = None
    domain_reputation: dict[str, Any] | None = None
    ai_summary: dict[str, Any] | None = None
    history: list[dict[str, Any]] = Field(default_factory=list)
