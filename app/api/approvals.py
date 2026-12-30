"""HITL approval queue and emergency capability-token revocation endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.api.deps import ContainerDep
from app.schemas import ApprovalDecisionRequest, RiskTier

router = APIRouter(tags=["approvals"])


@router.get("/approvals/pending")
def list_pending_approvals(c: ContainerDep) -> dict:
    # Combine in-memory ScopeGuard pending items and DB-persisted pending items
    seen: dict[str, dict] = {}
    for row in c.db.list_approvals(status="pending"):
        seen[row["request_id"]] = row
    for req in c.scope_guard.list_pending_approvals():
        seen[req.request_id] = req.model_dump()
    return {"approvals": list(seen.values())}


@router.post("/approvals/{request_id}/decision")
def decide_approval(
    request_id: str,
    body: ApprovalDecisionRequest,
    c: ContainerDep,
) -> dict:
    req = c.scope_guard.decide_approval(request_id, body.decision)
    if req is None:
        db_row = c.db.get_approval(request_id)
        if db_row is None:
            raise HTTPException(status_code=404, detail=f"Approval '{request_id}' not found")
        db_row["status"] = "approved" if body.decision == "approve" else "denied"
        c.db.upsert_approval(db_row)
        target_host = db_row["target_host"]
        http_method = db_row.get("http_method", "GET")
        path_prefix = db_row.get("path_prefix", "/")
        risk_tier = RiskTier(db_row.get("risk_tier", "TIER_1_INTEL"))
        ttl_sec = int(db_row.get("ttl_sec", 300))
        max_requests = int(db_row.get("max_requests", 5))
        status_out = db_row["status"]
    else:
        c.db.upsert_approval(req.model_dump())
        target_host = req.target_host
        http_method = req.http_method
        path_prefix = req.path_prefix
        risk_tier = RiskTier(str(req.risk_tier))
        ttl_sec = req.ttl_sec
        max_requests = req.max_requests
        status_out = req.status

    token_info = None
    if status_out == "approved" and risk_tier != RiskTier.TIER_4_BLOCKED:
        tok = c.egress_gateway.issue_token(
            host=target_host,
            http_method=http_method,
            path_prefix=path_prefix,
            risk_tier=risk_tier,
            ttl_sec=ttl_sec,
            max_requests=max_requests,
        )
        token_info = {
            "token_id": tok.token_id,
            "host": tok.host,
            "http_method": tok.http_method,
            "path_prefix": tok.path_prefix,
            "expires_at": tok.expires_at,
            "max_requests": tok.max_requests,
        }
    return {"request_id": request_id, "status": status_out, "token": token_info}


@router.post("/tokens/revoke-all")
def revoke_all_tokens(c: ContainerDep) -> dict:
    revoked = c.egress_gateway.revoke_all()
    return {"revoked_count": revoked}
