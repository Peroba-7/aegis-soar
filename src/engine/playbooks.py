from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from src.domain.models import ActionType


class Playbook(BaseModel):
    event_type: str
    description: str = ""
    action: ActionType
    ttl_seconds: int = Field(default=1800, ge=60, le=86400)


def load_playbooks(directory: Path) -> dict[str, Playbook]:
    playbooks: dict[str, Playbook] = {}
    if not directory.is_dir():
        return playbooks
    for file in sorted(directory.glob("*.y*ml")):
        data = yaml.safe_load(file.read_text(encoding="utf-8")) or {}
        playbook = Playbook(**data)
        playbooks[playbook.event_type] = playbook
    return playbooks
