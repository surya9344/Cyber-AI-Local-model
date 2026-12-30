"""Local-first LLM provider status and configuration endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.api.deps import ContainerDep
from app.schemas import ModelConfigRequest

router = APIRouter(prefix="/models", tags=["models"])


@router.get("")
def get_models(c: ContainerDep) -> dict:
    status = c.llm.status()
    status["ollama_models"] = c.llm.list_ollama_models(timeout_sec=0.8)
    status["ollama_available"] = bool(status["ollama_models"]) or c.llm.is_ollama_available(timeout_sec=0.6)
    return status


@router.put("/config")
def update_model_config(
    body: ModelConfigRequest,
    c: ContainerDep,
) -> dict:
    try:
        updated = c.llm.configure(
            provider=body.provider,
            model=body.model,
            base_url=body.base_url,
            timeout_sec=body.timeout_sec,
        )
        c.audit_log.append(
            "llm_config_updated",
            {"provider": updated["active_provider"], "model": updated["active_model"]},
            actor="operator",
        )
        return updated
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
