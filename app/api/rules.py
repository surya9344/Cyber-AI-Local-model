"""Declarative learned rules endpoints with monotonic safety floor and rollback."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.api.deps import ContainerDep
from app.schemas import RulePatchRequest

router = APIRouter(tags=["rules"])


@router.get("/rules")
def list_rules(c: ContainerDep) -> dict:
    doc = c.learning.list_rules()
    stats_list = c.db.get_rule_stats()
    stats_map = {s["rule_id"]: s for s in stats_list} if isinstance(stats_list, list) else {}
    enriched = []
    for r in doc.get("rules", []):
        st = stats_map.get(r["rule_id"], {})
        enriched.append({**r, "stats": st})
    return {"version": doc.get("version", 1), "updated_at": doc.get("updated_at"), "rules": enriched}


@router.patch("/rules/{rule_id}")
def patch_rule(
    rule_id: str,
    body: RulePatchRequest,
    c: ContainerDep,
) -> dict:
    try:
        updated = c.learning.patch_rule(
            rule_id,
            enabled=body.enabled,
            confidence=body.confidence,
            note=body.note,
            human_approved=body.human_approved,
        )
        return {"rule": updated}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@router.post("/rules/{rule_id}/rollback")
def rollback_rule(rule_id: str, c: ContainerDep) -> dict:
    try:
        restored = c.learning.rollback_rule(rule_id)
        return {"rule": restored}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
