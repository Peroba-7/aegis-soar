from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SETTINGS = PROJECT_ROOT / "config" / "settings.yaml"
DEFAULT_PLAYBOOKS = PROJECT_ROOT / "playbooks"


@dataclass
class Settings:
    protected_cidrs: list[str] = field(
        default_factory=lambda: ["127.0.0.0/8", "10.0.0.1/32", "192.168.1.1/32"]
    )
    auto_approve_severities: set[str] = field(default_factory=set)
    executor_mode: str = "dry-run"
    playbooks_dir: Path = DEFAULT_PLAYBOOKS
    # None = só memória (padrão nos testes). Caminho = SQLite.
    database: str | None = None
    ttl_check_seconds: float = 15.0
    # False só nos testes; no settings.yaml vem ligado.
    auth_enabled: bool = False
    # Enriquecimento por CISA KEV + FIRST EPSS (desligado nos testes).
    enrichment_enabled: bool = False
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    epss_url: str = "https://api.first.org/data/v1/epss"
    epss_high_threshold: float = 0.5
    epss_medium_threshold: float = 0.1
    # Correlação: janela (segundos) para agrupar incidentes na mesma campanha.
    correlation_window_seconds: float = 3600.0
    # Alertas e aprovação pelo Telegram (desligado nos testes).
    telegram_enabled: bool = False
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_alert_min_severity: str = "HIGH"
    # Reputação de IP por listas públicas (desligado nos testes).
    reputation_enabled: bool = False
    reputation_ttl_seconds: float = 6 * 3600.0
    # Reputação de domínio pela Destroylist (desligado nos testes).
    domain_reputation_enabled: bool = False
    domain_reputation_ttl_seconds: float = 6 * 3600.0
    # Resumo de incidente por IA local via Ollama (desligado nos testes).
    ai_enabled: bool = False
    ai_ollama_url: str = "http://127.0.0.1:11434"
    ai_model: str = "qwen2.5:3b"
    ai_timeout_seconds: float = 60.0
    ai_num_gpu: int | None = None   # 0 = só CPU


def load_settings(path: Path | None = None) -> Settings:
    # AEGIS_CONFIG permite apontar para outro arquivo (ex.: nos testes).
    path = path or Path(os.environ.get("AEGIS_CONFIG", DEFAULT_SETTINGS))
    if not path.exists():
        return Settings()
    raw: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    guard = raw.get("guardrails") or {}
    executor = raw.get("executor") or {}
    storage = raw.get("storage") or {}
    scheduler = raw.get("scheduler") or {}
    auth = raw.get("auth") or {}
    enrich = raw.get("enrichment") or {}
    tg = raw.get("telegram") or {}
    rep = raw.get("reputation") or {}
    dom = raw.get("domain_reputation") or {}
    ai = raw.get("ai") or {}
    database = storage.get("database")
    if database and database != ":memory:" and not Path(database).is_absolute():
        database = str(PROJECT_ROOT / database)
    defaults = Settings()
    return Settings(
        protected_cidrs=guard.get("protected_cidrs") or defaults.protected_cidrs,
        auto_approve_severities={s.upper() for s in guard.get("auto_approve_severities") or []},
        executor_mode=executor.get("mode", "dry-run"),
        database=database,
        ttl_check_seconds=float(scheduler.get("ttl_check_seconds", 15)),
        auth_enabled=bool(auth.get("enabled", True)),
        enrichment_enabled=bool(enrich.get("enabled", True)),
        kev_url=enrich.get("kev_url") or defaults.kev_url,
        epss_url=enrich.get("epss_url") or defaults.epss_url,
        epss_high_threshold=float(enrich.get("epss_high_threshold", defaults.epss_high_threshold)),
        epss_medium_threshold=float(enrich.get("epss_medium_threshold", defaults.epss_medium_threshold)),
        correlation_window_seconds=float((raw.get("correlation") or {}).get("window_seconds", defaults.correlation_window_seconds)),
        telegram_enabled=bool(tg.get("enabled", False)),
        telegram_bot_token=tg.get("bot_token") or "",
        telegram_chat_id=str(tg.get("chat_id") or ""),
        telegram_alert_min_severity=(tg.get("alert_min_severity") or defaults.telegram_alert_min_severity).upper(),
        reputation_enabled=bool(rep.get("enabled", False)),
        reputation_ttl_seconds=float(rep.get("ttl_hours", 6)) * 3600.0,
        domain_reputation_enabled=bool(dom.get("enabled", False)),
        domain_reputation_ttl_seconds=float(dom.get("ttl_hours", 6)) * 3600.0,
        ai_enabled=bool(ai.get("enabled", False)),
        # AEGIS_OLLAMA_URL vence o arquivo (usado no Docker: host.docker.internal).
        ai_ollama_url=os.environ.get("AEGIS_OLLAMA_URL") or ai.get("ollama_url") or defaults.ai_ollama_url,
        ai_model=ai.get("model") or defaults.ai_model,
        ai_timeout_seconds=float(ai.get("timeout_seconds", defaults.ai_timeout_seconds)),
        ai_num_gpu=int(ai["num_gpu"]) if ai.get("num_gpu") is not None else None,
    )
