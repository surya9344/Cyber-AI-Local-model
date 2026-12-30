"""Shared application container holding initialized CyberGuard subsystems."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Request

from app.config import Settings
from app.db import Database
from app.engine.learning import LearningEngine
from app.engine.llm_provider import LLMProvider
from app.engine.orchestrator import CyberOrchestrator
from app.security.audit_log import AuditLog
from app.security.egress_gateway import EgressGateway
from app.security.scope_guard import ScopeGuard


@dataclass
class AppContainer:
    settings: Settings
    db: Database
    audit_log: AuditLog
    scope_guard: ScopeGuard
    egress_gateway: EgressGateway
    learning: LearningEngine
    llm: LLMProvider
    orchestrator: CyberOrchestrator
    prompt_manifest_status: dict


def get_container(request: Request) -> AppContainer:
    return request.app.state.container


ContainerDep = Annotated[AppContainer, Depends(get_container)]
