import os

# Os testes nunca usam config/settings.yaml nem data/aegis.db.
os.environ["AEGIS_CONFIG"] = os.path.join(os.path.dirname(__file__), "_inexistente.yaml")

import pytest
from fastapi.testclient import TestClient

from src.api.main import create_app
from src.config import Settings
from src.engine import Orchestrator, load_playbooks
from src.executors import DryRunExecutor
from src.security.guardrails import GuardrailEngine


@pytest.fixture
def soar() -> Orchestrator:
    settings = Settings()
    return Orchestrator(
        guardrails=GuardrailEngine(protected_cidrs=settings.protected_cidrs),
        executor=DryRunExecutor(),
        playbooks=load_playbooks(settings.playbooks_dir),
    )


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(Settings()))
