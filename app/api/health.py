"""Health and capability discovery endpoint."""

from __future__ import annotations

import importlib.util
import shutil

from fastapi import APIRouter

from app.api.deps import ContainerDep

router = APIRouter(tags=["health"])


def _has_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


@router.get("/health")
def health(c: ContainerDep) -> dict:
    db_ok = c.db.health_check()
    rules_doc = c.learning.list_rules()
    counts = c.db.count_summary()
    ollama_ok = c.llm.is_ollama_available(timeout_sec=0.6)
    return {
        "status": "ok" if db_ok else "degraded",
        "version": c.settings.VERSION,
        "db_ok": db_ok,
        "ollama_available": ollama_ok,
        "active_provider": c.llm.provider,
        "active_model": c.llm.status()["active_model"],
        "rules_count": len(rules_doc.get("rules", [])),
        "episodes_count": counts["total_episodes"],
        "prompt_manifest_ok": bool(c.prompt_manifest_status.get("valid", False)),
        "capabilities": {
            "nmap": shutil.which("nmap") is not None,
            "openssl": shutil.which("openssl") is not None,
            "cryptography": _has_module("cryptography"),
            "dnspython": _has_module("dns"),
        },
    }
