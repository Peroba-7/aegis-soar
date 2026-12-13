"""Reputação de IP por listas públicas e gratuitas (sem chave de API).

Baixamos listas conhecidas de IPs/redes maliciosas, guardamos em cache no disco
e consultamos localmente: nenhum IP do incidente é enviado para terceiros.

Honestidade: estar numa lista é um sinal, não uma prova. Por isso cada fonte
tem um "piso" de severidade conservador, e a saída do Tor só gera uma etiqueta
informativa, sem escalar nada. Tudo é tolerante a falha: se uma lista não
baixar, usamos o cache; sem cache, o incidente segue sem reputação.
"""
from __future__ import annotations

import ipaddress
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from src.domain.models import Severity

# Primeiro IPv4 (com ou sem /CIDR) de uma linha; serve para .txt e JSON-lines.
_IP_TOKEN = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)\b")


@dataclass(frozen=True)
class Feed:
    name: str
    url: str
    label: str                  # texto curto para humanos
    floor: Severity | None      # severidade mínima sugerida (None = só informativo)


DEFAULT_FEEDS: tuple[Feed, ...] = (
    Feed("feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
         "servidor C2 de botnet (abuse.ch Feodo Tracker)", Severity.HIGH),
    Feed("spamhaus_drop", "https://www.spamhaus.org/drop/drop_v4.json",
         "rede sequestrada/criminosa (Spamhaus DROP)", Severity.HIGH),
    Feed("blocklist_de", "https://lists.blocklist.de/lists/all.txt",
         "atacante reportado recentemente (blocklist.de)", Severity.MEDIUM),
    Feed("tor_exit", "https://check.torproject.org/torbulkexitlist",
         "saída da rede Tor", None),
)


def parse_feed(text: str) -> tuple[set[str], list[ipaddress.IPv4Network]]:
    """Extrai IPs exatos e redes CIDR de uma lista, ignorando comentários."""
    ips: set[str] = set()
    nets: list[ipaddress.IPv4Network] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        m = _IP_TOKEN.search(line)
        if not m:
            continue
        token = m.group(1)
        try:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                if net.prefixlen == 32:
                    ips.add(str(net.network_address))
                else:
                    nets.append(net)
            else:
                ips.add(str(ipaddress.ip_address(token)))
        except ValueError:
            continue
    return ips, nets


@dataclass
class Reputation:
    ip: str
    listed: bool = False
    sources: list[str] = field(default_factory=list)   # nomes das listas
    labels: list[str] = field(default_factory=list)    # descrições legíveis
    public: bool = True        # False = IP privado/reservado (não se consulta)
    available: bool = False    # alguma lista estava carregada
    note: str = ""
    checked_at: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class _LoadedFeed:
    def __init__(self) -> None:
        self.ips: set[str] = set()
        self.nets: list[ipaddress.IPv4Network] = []
        self.loaded_at = 0.0

    @property
    def ready(self) -> bool:
        return bool(self.ips or self.nets)

    def contains(self, ip: ipaddress.IPv4Address) -> bool:
        return str(ip) in self.ips or any(ip in n for n in self.nets)


class IPReputation:
    def __init__(
        self,
        cache_dir: str | Path,
        feeds: tuple[Feed, ...] | list[Feed] = DEFAULT_FEEDS,
        ttl_seconds: float = 6 * 3600.0,
        timeout: float = 10.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.feeds = tuple(feeds)
        self.cache_dir = Path(cache_dir) / "reputation"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl_seconds
        self._client = client or httpx.Client(timeout=timeout, follow_redirects=True)
        self._lock = threading.Lock()
        self._data: dict[str, _LoadedFeed] = {f.name: _LoadedFeed() for f in self.feeds}

    def _cache_file(self, feed: Feed) -> Path:
        return self.cache_dir / f"{feed.name}.txt"

    def _refresh(self, feed: Feed) -> None:
        loaded = self._data[feed.name]
        if loaded.ready and (time.time() - loaded.loaded_at) < self.ttl:
            return
        text = None
        try:
            resp = self._client.get(feed.url)
            resp.raise_for_status()
            text = resp.text
            self._cache_file(feed).write_text(text, encoding="utf-8")
        except (httpx.HTTPError, OSError):
            if not loaded.ready:  # rede fora: tenta o cache em disco
                try:
                    text = self._cache_file(feed).read_text(encoding="utf-8")
                except OSError:
                    text = None
        if text is not None:
            loaded.ips, loaded.nets = parse_feed(text)
        # Marca a tentativa mesmo em falha, para não martelar a rede a cada alerta.
        loaded.loaded_at = time.time()

    def floor_for(self, rep: Reputation) -> Severity | None:
        """Maior piso de severidade entre as listas em que o IP aparece."""
        floors = [f.floor for f in self.feeds if f.name in rep.sources and f.floor]
        return max(floors, key=lambda s: s.rank) if floors else None

    def check(self, ip: str) -> Reputation:
        now = datetime.now(UTC).isoformat()
        try:
            addr = ipaddress.ip_address(ip.strip())
        except ValueError:
            return Reputation(ip=ip, public=False, note="IP inválido", checked_at=now)
        if not addr.is_global or addr.version != 4:
            return Reputation(ip=str(addr), public=False, checked_at=now,
                              note="IP privado/reservado: sem reputação pública")
        rep = Reputation(ip=str(addr), checked_at=now)
        with self._lock:
            for feed in self.feeds:
                self._refresh(feed)
                loaded = self._data[feed.name]
                if loaded.ready:
                    rep.available = True
                    if loaded.contains(addr):
                        rep.sources.append(feed.name)
                        rep.labels.append(feed.label)
        rep.listed = bool(rep.sources)
        if rep.listed:
            rep.note = "Listado como: " + "; ".join(rep.labels)
        elif rep.available:
            rep.note = "Não consta nas listas de reputação"
        else:
            rep.note = "Listas de reputação indisponíveis"
        return rep
