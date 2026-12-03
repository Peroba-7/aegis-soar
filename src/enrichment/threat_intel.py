"""Enriquecimento por inteligência de ameaça (CISA KEV + FIRST EPSS).

Quando um incidente traz uma CVE, consultamos duas fontes públicas e gratuitas:
- CISA KEV: a CVE já está sendo explorada em ataques reais?
- FIRST EPSS: qual a probabilidade (0..1) de ser explorada nos próximos 30 dias?

A ideia (inspirada no Watchtower) é priorizar pelo que é explorado, não só pela
gravidade. Tudo é tolerante a falha: se uma fonte não responde, o incidente segue
sem enriquecimento, nunca travando o fluxo.
"""
from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from src.domain.models import Severity

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


def find_cve(*texts: str | None) -> str | None:
    """Extrai a primeira CVE (ex.: CVE-2021-44228) de quaisquer textos dados."""
    for text in texts:
        if not text:
            continue
        m = CVE_RE.search(text)
        if m:
            return m.group(0).upper()
    return None


@dataclass
class Enrichment:
    cve: str | None = None
    known_exploited: bool = False       # consta no catálogo CISA KEV
    kev_ransomware: bool = False        # KEV marca uso em campanhas de ransomware
    epss_score: float | None = None     # 0..1 (FIRST EPSS)
    epss_percentile: float | None = None
    available: bool = False             # alguma fonte respondeu
    note: str = ""
    fetched_at: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)

    def suggested_floor(self, high_threshold: float, medium_threshold: float) -> Severity | None:
        """Severidade mínima sugerida pelo que se sabe da ameaça (nunca rebaixa)."""
        if self.known_exploited:
            return Severity.CRITICAL
        if self.epss_score is None:
            return None
        if self.epss_score >= high_threshold:
            return Severity.HIGH
        if self.epss_score >= medium_threshold:
            return Severity.MEDIUM
        return None


class ThreatIntel:
    def __init__(
        self,
        kev_url: str,
        epss_url: str,
        cache_dir: str | Path,
        kev_ttl_seconds: float = 86400.0,
        timeout: float = 8.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.kev_url = kev_url
        self.epss_url = epss_url
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.kev_ttl = kev_ttl_seconds
        self.timeout = timeout
        self._client = client or httpx.Client(timeout=timeout, follow_redirects=True)
        self._lock = threading.Lock()
        self._kev_cve: set[str] = set()
        self._kev_ransomware: set[str] = set()
        self._kev_loaded_at = 0.0
        self._epss_cache: dict[str, tuple[float | None, float | None]] = {}

    # ---------- CISA KEV ----------
    @property
    def _kev_file(self) -> Path:
        return self.cache_dir / "kev_catalog.json"

    def _load_kev_from_disk(self) -> bool:
        try:
            raw = json.loads(self._kev_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return False
        self._ingest_kev(raw)
        return True

    def _ingest_kev(self, raw: dict[str, Any]) -> None:
        cves, ransom = set(), set()
        for v in raw.get("vulnerabilities", []):
            cve = (v.get("cveID") or "").upper()
            if not cve:
                continue
            cves.add(cve)
            if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known":
                ransom.add(cve)
        self._kev_cve, self._kev_ransomware = cves, ransom

    def _refresh_kev(self) -> None:
        """Garante um catálogo KEV utilizável, preferindo a rede e caindo no cache."""
        fresh = self._kev_cve and (time.time() - self._kev_loaded_at) < self.kev_ttl
        if fresh:
            return
        try:
            resp = self._client.get(self.kev_url)
            resp.raise_for_status()
            data = resp.json()
            self._ingest_kev(data)
            self._kev_loaded_at = time.time()
            self._kev_file.write_text(json.dumps(data), encoding="utf-8")
            return
        except (httpx.HTTPError, ValueError, OSError):
            # Rede indisponível: usa o catálogo em cache, se existir.
            if not self._kev_cve and self._load_kev_from_disk():
                self._kev_loaded_at = time.time()

    # ---------- FIRST EPSS ----------
    def _fetch_epss(self, cve: str) -> tuple[float | None, float | None]:
        if cve in self._epss_cache:
            return self._epss_cache[cve]
        score = percentile = None
        try:
            resp = self._client.get(self.epss_url, params={"cve": cve})
            resp.raise_for_status()
            rows = resp.json().get("data", [])
            if rows:
                score = float(rows[0]["epss"])
                percentile = float(rows[0]["percentile"])
        except (httpx.HTTPError, ValueError, KeyError, IndexError):
            pass
        self._epss_cache[cve] = (score, percentile)
        return score, percentile

    # ---------- API ----------
    def enrich(self, cve: str | None) -> Enrichment:
        if not cve:
            return Enrichment()
        cve = cve.upper()
        with self._lock:
            self._refresh_kev()
            known = cve in self._kev_cve
            ransom = cve in self._kev_ransomware
            score, percentile = self._fetch_epss(cve)
        available = bool(self._kev_cve) or score is not None
        parts = []
        if known:
            parts.append("explorada ativamente (CISA KEV)")
            if ransom:
                parts.append("ligada a ransomware")
        if score is not None:
            parts.append(f"EPSS {score:.0%}")
        note = f"{cve}: " + ", ".join(parts) if parts else (
            f"{cve}: sem sinais de exploração nas fontes" if available else
            f"{cve}: fontes de inteligência indisponíveis"
        )
        return Enrichment(
            cve=cve, known_exploited=known, kev_ransomware=ransom,
            epss_score=score, epss_percentile=percentile,
            available=available, note=note,
            fetched_at=datetime.now(UTC).isoformat(),
        )
