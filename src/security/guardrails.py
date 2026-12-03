from __future__ import annotations

import ipaddress
from dataclasses import dataclass


@dataclass(frozen=True)
class GuardrailVerdict:
    allowed: bool
    requires_human_approval: bool
    reason: str


class GuardrailEngine:
    def __init__(
        self,
        protected_cidrs: list[str] | None = None,
        auto_approve_severities: set[str] | None = None,
    ) -> None:
        raw_cidrs = protected_cidrs or [
            "127.0.0.0/8",
            "10.0.0.1/32",
            "192.168.1.1/32",
        ]
        self.protected_networks = [ipaddress.ip_network(cidr, strict=False) for cidr in raw_cidrs]
        self.auto_approve_severities = auto_approve_severities or set()

    def evaluate(self, target_ip: str, severity: str) -> GuardrailVerdict:
        try:
            ip_obj = ipaddress.ip_address(target_ip.strip())
        except ValueError:
            return GuardrailVerdict(
                allowed=False,
                requires_human_approval=False,
                reason=f"Endereço IP inválido rejeitado pelos guardrails: '{target_ip}'",
            )

        if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified:
            return GuardrailVerdict(
                allowed=False,
                requires_human_approval=False,
                reason=f"IP especial protegido por padrão ({ip_obj}): contenção proibida.",
            )

        for net in self.protected_networks:
            if ip_obj in net:
                return GuardrailVerdict(
                    allowed=False,
                    requires_human_approval=False,
                    reason=f"Alvo {ip_obj} pertence à rede protegida ({net}). Bloqueio abortado.",
                )

        needs_approval = severity.upper() not in self.auto_approve_severities
        return GuardrailVerdict(
            allowed=True,
            requires_human_approval=needs_approval,
            reason="Alvo validado contra allowlist. Aguardando aprovação humana."
            if needs_approval
            else "Alvo validado e elegível para contenção automática.",
        )
