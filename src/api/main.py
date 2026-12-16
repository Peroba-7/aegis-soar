"""API HTTP do Aegis SOAR. Toda a regra de negócio fica em src.engine."""
from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from src.ai import OllamaSummarizer, SummaryUnavailableError
from src.config import Settings, load_settings
from src.domain.models import IncidentInput, IncidentRecord
from src.domain.state_machine import InvalidStateTransitionError
from src.engine import IncidentNotFoundError, Orchestrator, load_playbooks
from src.engine.orchestrator import SummaryDisabledError
from src.enrichment import DomainReputationChecker, IPReputation, ThreatIntel
from src.executors import build_executor
from src.notifications import TelegramNotifier
from src.security.auth import KeyStore, Principal, Role
from src.security.guardrails import GuardrailEngine
from src.storage import SQLiteStore

WEB_DIR = Path(__file__).resolve().parent.parent / "web"
log = logging.getLogger("aegis")


class Decision(BaseModel):
    actor: str = "analista"  # ignorado quando a autenticação está ligada
    note: str = ""


READ = {Role.VIEWER, Role.ANALYST}
SEND = {Role.SENSOR, Role.ANALYST}
ACT = {Role.ANALYST}


def build_orchestrator(settings: Settings) -> Orchestrator:
    store = SQLiteStore(settings.database) if settings.database else None
    intel = None
    if settings.enrichment_enabled:
        cache_dir = Path(settings.database).parent if settings.database else Path("data")
        intel = ThreatIntel(settings.kev_url, settings.epss_url, cache_dir)
    reputation = None
    if settings.reputation_enabled:
        cache_dir = Path(settings.database).parent if settings.database else Path("data")
        reputation = IPReputation(cache_dir, ttl_seconds=settings.reputation_ttl_seconds)
    domain_reputation = None
    if settings.domain_reputation_enabled:
        cache_dir = Path(settings.database).parent if settings.database else Path("data")
        domain_reputation = DomainReputationChecker(cache_dir, ttl_seconds=settings.domain_reputation_ttl_seconds)
    summarizer = None
    if settings.ai_enabled:
        summarizer = OllamaSummarizer(settings.ai_ollama_url, settings.ai_model, settings.ai_timeout_seconds,
                                      num_gpu=settings.ai_num_gpu)
    notifier = None
    if settings.telegram_enabled and settings.telegram_bot_token and settings.telegram_chat_id:
        notifier = TelegramNotifier(
            settings.telegram_bot_token, settings.telegram_chat_id,
            settings.telegram_alert_min_severity,
        )
    orch = Orchestrator(
        repository=store,
        ledger=store.ledger() if store else None,
        intel=intel,
        alerter=notifier,
        reputation=reputation,
        domain_reputation=domain_reputation,
        summarizer=summarizer,
        epss_high_threshold=settings.epss_high_threshold,
        epss_medium_threshold=settings.epss_medium_threshold,
        correlation_window_seconds=settings.correlation_window_seconds,
        guardrails=GuardrailEngine(
            protected_cidrs=settings.protected_cidrs,
            auto_approve_severities=settings.auto_approve_severities,
        ),
        executor=build_executor(settings.executor_mode),
        playbooks=load_playbooks(settings.playbooks_dir),
    )
    orch.telegram = notifier  # usado pelo long-polling no lifespan
    return orch


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    soar = build_orchestrator(settings)
    keys = KeyStore(settings.database or ":memory:")
    bearer = HTTPBearer(auto_error=False)

    def require(roles: set[Role]):
        def dependency(cred: HTTPAuthorizationCredentials | None = Depends(bearer)) -> Principal:
            if not settings.auth_enabled:
                return Principal("anonimo", Role.ANALYST)
            principal = keys.authenticate(cred.credentials if cred else None)
            if principal is None:
                raise HTTPException(401, "Chave de API ausente ou inválida",
                                    headers={"WWW-Authenticate": "Bearer"})
            if principal.role not in roles:
                raise HTTPException(403, f"O papel '{principal.role.value}' não pode fazer isso")
            return principal
        return dependency

    def actor(p: Principal, d: Decision) -> str:
        return p.name if settings.auth_enabled else d.actor

    async def ttl_loop() -> None:
        while True:
            await asyncio.sleep(settings.ttl_check_seconds)
            try:
                expired = await asyncio.to_thread(soar.expire_due)
                if expired:
                    log.info("Rollback automático por TTL: %s", ", ".join(expired))
            except Exception:  # o agendador nunca pode derrubar a API
                log.exception("Falha no agendador de TTL")

    async def telegram_loop() -> None:
        notifier = getattr(soar, "telegram", None)
        if notifier is None:
            return
        while True:
            try:
                updates = await asyncio.to_thread(notifier.get_updates)
                if updates:
                    await asyncio.to_thread(notifier.process_updates, updates, soar)
            except Exception:  # o poller nunca derruba a API
                log.exception("Falha no poller do Telegram")
                await asyncio.sleep(3)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        tasks = [asyncio.create_task(ttl_loop())]
        if getattr(soar, "telegram", None) is not None:
            tasks.append(asyncio.create_task(telegram_loop()))
        yield
        for t in tasks:
            t.cancel()
        for t in tasks:
            with contextlib.suppress(asyncio.CancelledError):
                await t

    app = FastAPI(title="Aegis SOAR", version="0.4.0", lifespan=lifespan)
    app.state.soar = soar
    app.state.keys = keys
    app.mount("/static", StaticFiles(directory=WEB_DIR / "static"), name="static")

    @app.exception_handler(IncidentNotFoundError)
    async def _not_found(_: Request, exc: IncidentNotFoundError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(SummaryDisabledError)
    async def _ai_off(_: Request, exc: SummaryDisabledError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(SummaryUnavailableError)
    async def _ai_down(_: Request, exc: SummaryUnavailableError) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": str(exc)})

    @app.exception_handler(InvalidStateTransitionError)
    async def _conflict(_: Request, exc: InvalidStateTransitionError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.get("/", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(WEB_DIR / "templates" / "dashboard.html")

    @app.get("/api/health")
    def health() -> dict:
        return {
            "status": "ok",
            "executor": type(soar.executor).__name__,
            "storage": "sqlite" if settings.database else "memory",
            "playbooks": sorted(soar.playbooks),
            "auth": settings.auth_enabled,
            "enrichment": settings.enrichment_enabled,
            "telegram": getattr(soar, "telegram", None) is not None,
            "reputation": soar.reputation is not None,
            "domain_reputation": soar.domain_reputation is not None,
            "ai": soar.summarizer is not None,
        }

    @app.get("/api/me")
    def me(p: Principal = Depends(require(READ | SEND))) -> dict:
        return {"name": p.name, "role": p.role.value, "auth": settings.auth_enabled}

    @app.post("/api/incidents", status_code=201)
    def create_incident(
        data: IncidentInput, response: Response, p: Principal = Depends(require(SEND))
    ) -> IncidentRecord:
        incident = soar.ingest(data, reported_by=p.name)
        if incident.occurrences > 1:
            response.status_code = 200  # somado a um incidente já ativo
        return incident

    @app.get("/api/incidents")
    def list_incidents(_: Principal = Depends(require(READ))) -> list[IncidentRecord]:
        return soar.list()

    @app.get("/api/incidents/{incident_id}")
    def get_incident(incident_id: str, _: Principal = Depends(require(READ))) -> IncidentRecord:
        return soar.get(incident_id)

    @app.post("/api/incidents/{incident_id}/approve")
    def approve(incident_id: str, d: Decision, p: Principal = Depends(require(ACT))) -> IncidentRecord:
        return soar.approve(incident_id, actor(p, d), d.note)

    @app.post("/api/incidents/{incident_id}/reject")
    def reject(incident_id: str, d: Decision, p: Principal = Depends(require(ACT))) -> IncidentRecord:
        return soar.reject(incident_id, actor(p, d), d.note)

    @app.post("/api/incidents/{incident_id}/execute")
    def execute(incident_id: str, d: Decision, p: Principal = Depends(require(ACT))) -> IncidentRecord:
        return soar.execute(incident_id, actor(p, d))

    @app.post("/api/incidents/{incident_id}/rollback")
    def rollback(incident_id: str, d: Decision, p: Principal = Depends(require(ACT))) -> IncidentRecord:
        return soar.rollback(incident_id, actor(p, d), d.note)

    @app.post("/api/incidents/{incident_id}/summary")
    def summary(incident_id: str, d: Decision, p: Principal = Depends(require(ACT))) -> IncidentRecord:
        return soar.summarize(incident_id, actor(p, d))

    @app.get("/api/ai/status")
    def ai_status(_: Principal = Depends(require(READ))) -> dict:
        if soar.summarizer is None:
            return {"enabled": False}
        return {"enabled": True, **soar.summarizer.status()}

    @app.get("/api/metrics")
    def metrics(_: Principal = Depends(require(READ))) -> dict:
        return soar.metrics()

    @app.get("/api/audit")
    def audit(_: Principal = Depends(require(READ))) -> dict:
        ok, message = soar.ledger.verify_integrity()
        return {"intact": ok, "message": message, "entries": soar.ledger.entries}

    return app


app = create_app()
