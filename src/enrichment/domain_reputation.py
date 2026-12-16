"""Reputação de domínio pela Destroylist (PhishDestroy, licença MIT).

Mesma ideia da reputação de IP: baixamos a lista pública de domínios de
phishing e golpe, guardamos em cache no disco e consultamos localmente.
Nenhum domínio do incidente é enviado para terceiros.

Usamos só a lista "primary_active": a base curada pelo projeto, filtrada para
domínios que ainda resolvem no DNS. A lista da comunidade fica de fora para
reduzir falso positivo. Um subdomínio herda a marca do domínio listado
(login.golpe.com conta se golpe.com estiver na lista).

Honestidade: estar listado é um sinal, não uma prova. O piso de severidade é
conservador (MEDIUM) e tudo é tolerante a falha: sem rede, usa o cache; sem
cache, o incidente segue sem reputação de domínio.
"""
from __future__ import annotations

import re
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from src.domain.models import Severity, normalize_domain

DESTROYLIST_URL = (
    "https://cdn.jsdelivr.net/gh/phishdestroy/destroylist@main/"
    "rootlist/formats/primary_active/domains.txt"
)
DESTROYLIST_LABEL = "domínio de phishing/golpe (PhishDestroy Destroylist)"

# Linhas de hosts ("0.0.0.0 dominio") também são aceitas: pega o último campo.
_HOSTS_PREFIX = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1)\s+")


def parse_domains(text: str) -> set[str]:
    """Extrai domínios de uma lista .txt ou hosts, ignorando comentários."""
    domains: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;!":
            continue
        line = _HOSTS_PREFIX.sub("", line).split()[0]
        domain = normalize_domain(line)
        if domain:
            domains.add(domain)
    return domains


def _candidates(domain: str) -> list[str]:
    """login.golpe.com.br -> [login.golpe.com.br, golpe.com.br, com.br]."""
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


@dataclass
class DomainReputation:
    domain: str
    listed: bool = False
    matched: str | None = None   # entrada da lista que bateu (o próprio domínio ou um pai)
    source: str = "destroylist"
    label: str = ""
    available: bool = False      # a lista estava carregada
    note: str = ""
    checked_at: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class _Loaded:
    domains: set[str] = field(default_factory=set)
    loaded_at: float = 0.0

    @property
    def ready(self) -> bool:
        return bool(self.domains)


class DomainReputationChecker:
    floor: Severity = Severity.MEDIUM

    def __init__(
        self,
        cache_dir: str | Path,
        url: str = DESTROYLIST_URL,
        ttl_seconds: float = 6 * 3600.0,
        timeout: float = 15.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.url = url
        self.cache_file = Path(cache_dir) / "reputation" / "destroylist.txt"
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl_seconds
        self._client = client or httpx.Client(timeout=timeout, follow_redirects=True)
        self._lock = threading.Lock()
        self._data = _Loaded()

    def _refresh(self) -> None:
        if self._data.ready and (time.time() - self._data.loaded_at) < self.ttl:
            return
        text = None
        try:
            resp = self._client.get(self.url)
            resp.raise_for_status()
            text = resp.text
            self.cache_file.write_text(text, encoding="utf-8")
        except (httpx.HTTPError, OSError):
            if not self._data.ready:  # rede fora: tenta o cache em disco
                try:
                    text = self.cache_file.read_text(encoding="utf-8")
                except OSError:
                    text = None
        if text is not None:
            self._data.domains = parse_domains(text)
        # Marca a tentativa mesmo em falha, para não martelar a rede a cada alerta.
        self._data.loaded_at = time.time()

    def check(self, domain: str) -> DomainReputation:
        now = datetime.now(UTC).isoformat()
        name = normalize_domain(domain)
        if not name:
            return DomainReputation(domain=str(domain), note="Domínio inválido", checked_at=now)
        rep = DomainReputation(domain=name, checked_at=now)
        with self._lock:
            self._refresh()
            if self._data.ready:
                rep.available = True
                for candidate in _candidates(name):
                    if candidate in self._data.domains:
                        rep.listed, rep.matched = True, candidate
                        break
        if rep.listed:
            rep.label = DESTROYLIST_LABEL
            via = "" if rep.matched == name else f" (via {rep.matched})"
            rep.note = f"Listado como {DESTROYLIST_LABEL}{via}"
        elif rep.available:
            rep.note = "Não consta na Destroylist"
        else:
            rep.note = "Lista de domínios indisponível"
        return rep
