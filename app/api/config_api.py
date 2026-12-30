"""Scope and egress allowlist policy configuration endpoints."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Body, HTTPException

from app.api.deps import ContainerDep

router = APIRouter(prefix="/config", tags=["config"])


@router.get("/scope")
def get_scope(c: ContainerDep) -> dict:
    return c.scope_guard.get_policy()


@router.put("/scope")
def put_scope(policy: Annotated[dict[str, Any], Body(...)], c: ContainerDep) -> dict:
    ok, err = c.scope_guard.update_policy(policy)
    if not ok:
        raise HTTPException(status_code=400, detail=err or "Invalid scope policy")
    return {"ok": True, "policy": c.scope_guard.get_policy()}


@router.get("/egress")
def get_egress(c: ContainerDep) -> dict:
    return c.egress_gateway.get_allowlist()


@router.put("/egress")
def put_egress(allowlist: Annotated[dict[str, Any], Body(...)], c: ContainerDep) -> dict:
    ok, err = c.egress_gateway.update_allowlist(allowlist)
    if not ok:
        raise HTTPException(status_code=400, detail=err or "Invalid egress allowlist")
    return {"ok": True, "allowlist": c.egress_gateway.get_allowlist()}
