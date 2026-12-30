"""FastAPI application entrypoint for CyberGuard Multi-Agent AI."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles

from app.api import approvals, audit, config_api, findings, health, learning, models, rules, scans
from app.api.deps import AppContainer
from app.config import Settings, get_settings
from app.db import Database
from app.engine.learning import LearningEngine, verify_prompt_manifest
from app.engine.llm_provider import LLMProvider
from app.engine.orchestrator import CyberOrchestrator
from app.security.audit_log import AuditLog
from app.security.egress_gateway import EgressGateway
from app.security.scope_guard import ScopeGuard

STATIC_DIR = Path(__file__).resolve().parent / "static"


def build_container(settings: Settings) -> AppContainer:
    """Initialize all core CyberGuard subsystems deterministically."""
    settings.ensure_data_dirs()
    db = Database(settings.DB_PATH)
    audit_log = AuditLog(settings.AUDIT_LOG_PATH)
    scope_guard = ScopeGuard(settings.SCOPE_PATH, audit_log=audit_log)
    egress_gateway = EgressGateway(settings.EGRESS_ALLOWLIST_PATH, audit_log=audit_log)
    learning = LearningEngine(settings, db, audit_log=audit_log)
    llm = LLMProvider(
        provider=settings.LLM_PROVIDER,
        ollama_host=settings.OLLAMA_HOST,
        ollama_model=settings.OLLAMA_MODEL,
        timeout_sec=settings.LLM_TIMEOUT_SEC,
        openai_base_url=settings.OPENAI_COMPAT_BASE_URL,
        openai_model=settings.OPENAI_COMPAT_MODEL,
        openai_api_key=settings.OPENAI_COMPAT_API_KEY,
    )
    orchestrator = CyberOrchestrator(
        settings=settings,
        db=db,
        audit_log=audit_log,
        scope_guard=scope_guard,
        egress_gateway=egress_gateway,
        learning=learning,
        llm=llm,
    )
    manifest_status = verify_prompt_manifest(settings.PROMPTS_DIR)
    audit_log.append(
        "server_initialized",
        {
            "version": settings.VERSION,
            "provider": llm.provider,
            "prompt_manifest_valid": bool(manifest_status.get("valid", False)),
            "scope_valid": scope_guard.is_valid,
            "egress_valid": egress_gateway.is_valid,
        },
        actor="system",
    )
    return AppContainer(
        settings=settings,
        db=db,
        audit_log=audit_log,
        scope_guard=scope_guard,
        egress_gateway=egress_gateway,
        learning=learning,
        llm=llm,
        orchestrator=orchestrator,
        prompt_manifest_status=manifest_status,
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    cfg = settings or get_settings()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        container = build_container(cfg)
        application.state.container = container
        try:
            yield
        finally:
            container.db.close()

    application = FastAPI(
        title=cfg.APP_NAME,
        version=cfg.VERSION,
        description="Strictly defensive, local-first multi-agent cybersecurity platform with bounded self-learning.",
        lifespan=lifespan,
    )

    @application.middleware("http")
    async def security_headers_middleware(request: Request, call_next) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'",
        )
        return response

    # Mount REST & SSE routers under /api
    for mod in (health, scans, findings, rules, learning, approvals, audit, config_api, models):
        application.include_router(mod.router, prefix="/api")

    if STATIC_DIR.exists():
        application.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @application.get("/", include_in_schema=False)
    def serve_spa() -> Response:
        index_path = STATIC_DIR / "index.html"
        if index_path.exists():
            return FileResponse(str(index_path), media_type="text/html; charset=utf-8")
        return HTMLResponse(
            "<!doctype html><html><body><h1>CyberGuard Multi-Agent AI</h1>"
            "<p>API running. Visit <a href='/api/health'>/api/health</a> or <a href='/docs'>/docs</a>.</p></body></html>"
        )

    return application


app = create_app()
