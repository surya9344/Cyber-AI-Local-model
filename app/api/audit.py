"""Hash-chained audit log inspection and verification endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Query

from app.api.deps import ContainerDep

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("")
def list_audit(
    c: ContainerDep,
    limit: int = Query(default=100, ge=1, le=1000),
) -> dict:
    return {"entries": c.audit_log.read_recent(limit=limit)}


@router.get("/verify")
def verify_audit(c: ContainerDep) -> dict:
    return c.audit_log.verify_chain()
