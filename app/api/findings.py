"""Findings query and analyst feedback endpoints."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.api.deps import ContainerDep
from app.schemas import FeedbackRequest, MistakeCode

router = APIRouter(tags=["findings"])


@router.get("/findings")
def list_findings(
    c: ContainerDep,
    scan_id: str | None = Query(default=None),
    domain: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    verdict: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
) -> dict:
    findings = c.db.list_findings(
        scan_id=scan_id,
        domain=domain,
        severity=severity,
        verdict=verdict,
        q=q,
        limit=limit,
    )
    return {"findings": findings}


@router.post("/findings/{finding_id}/feedback")
def submit_feedback(
    finding_id: str,
    body: FeedbackRequest,
    c: ContainerDep,
) -> dict:
    finding = c.db.get_finding(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")

    rule_id = finding["rule_id"]
    scan_id = finding["scan_id"]
    fb = c.db.record_feedback(finding_id, scan_id, rule_id, body.verdict, body.note)

    stats = c.db.update_rule_stats(
        rule_id,
        confirmed_delta=1 if body.verdict == "confirmed" else 0,
        fp_delta=1 if body.verdict == "false_positive" else 0,
        accepted_risk_delta=1 if body.verdict == "accepted_risk" else 0,
    )

    mistake = None
    if body.verdict == "false_positive":
        mistake = c.learning.log_mistake(
            MistakeCode.FALSE_POSITIVE_RULE,
            f"Analyst marked finding {finding_id} ({rule_id}) as false_positive. Note: {body.note or 'none'}",
            rule_id=rule_id,
            scan_id=scan_id,
            agent="analyst_feedback",
            severity="MEDIUM",
            details={"finding_id": finding_id, "note": body.note},
        )

    tuning = c.learning.tune_rule_confidence(rule_id)
    c.audit_log.append(
        "finding_feedback_recorded",
        {"finding_id": finding_id, "rule_id": rule_id, "verdict": body.verdict},
        actor="operator",
    )
    return {
        "feedback": fb,
        "rule_stats": stats,
        "mistake_logged": mistake is not None,
        "tuning": tuning,
    }
