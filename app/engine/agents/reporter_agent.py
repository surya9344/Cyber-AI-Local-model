"""Reporter & Remediation Advisor Agent: deduplication, risk scoring, draft-only playbooks, Markdown export."""

from __future__ import annotations

from typing import Any

from app.engine.agents.base import AgentContext, AgentResult, BaseAgent
from app.schemas import Finding, RemediationPlan, Severity, ValidationVerdict

_SEVERITY_WEIGHTS: dict[str, float] = {
    Severity.CRITICAL.value: 28.0,
    Severity.HIGH.value: 16.0,
    Severity.MEDIUM.value: 8.0,
    Severity.LOW.value: 3.0,
    Severity.INFO.value: 1.0,
}

_SNIPPETS: dict[str, tuple[str, str, str]] = {
    "LOCAL_WILDCARD_BIND": (
        "# Example: bind local-only service to loopback\nhost = \"127.0.0.1\"  # instead of 0.0.0.0",
        "Check listening sockets (`ss -tlnp` or re-run CyberGuard) to confirm loopback binding.",
        "Restore previous host binding in service configuration and restart.",
    ),
    "LOCAL_RISKY_PORT": (
        "# Example (UFW): restrict risky legacy port\nsudo ufw deny in on eth0 to any port <PORT> proto tcp",
        "Verify port is no longer exposed externally using local socket listing.",
        "Remove the firewall rule (`sudo ufw delete deny ...`) if service exposure is explicitly approved.",
    ),
    "HTTP_MISSING_HSTS": (
        "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "Inspect HTTPS response headers with `curl -sI https://<host> | grep -i strict-transport-security`.",
        "Remove header from reverse proxy config if HTTPS is not yet enforced on all subdomains.",
    ),
    "HTTP_MISSING_CSP": (
        "Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; object-src 'none'",
        "Verify header presence and check browser console for unintended resource blocks.",
        "Temporarily switch to `Content-Security-Policy-Report-Only` to avoid breaking legitimate assets.",
    ),
    "HTTP_MISSING_XFO": (
        "X-Frame-Options: DENY",
        "Confirm header is present in response headers.",
        "Switch to `SAMEORIGIN` or remove if authorized framing is required.",
    ),
    "HTTP_MISSING_XCTO": (
        "X-Content-Type-Options: nosniff",
        "Confirm `x-content-type-options: nosniff` appears in HTTP responses.",
        "Remove directive from proxy config if incompatible with legacy assets.",
    ),
    "HTTP_WEAK_CORS": (
        "Access-Control-Allow-Origin: https://trusted-origin.example\nVary: Origin",
        "Verify non-allowlisted origins do not receive CORS allow headers.",
        "Revert proxy CORS header directive to prior approved configuration.",
    ),
    "HTTP_INSECURE_COOKIE": (
        "Set-Cookie: session=<value>; Secure; HttpOnly; SameSite=Lax; Path=/",
        "Inspect response Set-Cookie headers over HTTPS to verify Secure/HttpOnly/SameSite flags.",
        "Revert cookie attribute config if a local HTTP-only dev environment is affected.",
    ),
    "TLS_EXPIRING_SOON": (
        "# Renew certificate via your ACME/CA workflow (review before running)\n# certbot renew --dry-run",
        "Re-check certificate `notAfter` date after renewal and reload web server.",
        "Keep previous certificate/key backup until new certificate validates cleanly.",
    ),
}


def compute_risk_score(findings: list[Finding]) -> tuple[float, str]:
    """Compute a bounded 0-100 risk score and A-F posture grade excluding false positives."""
    score = 0.0
    for f in findings:
        verdict = f.verdict.value if isinstance(f.verdict, ValidationVerdict) else str(f.verdict)
        if verdict == ValidationVerdict.FALSE_POSITIVE.value:
            continue
        sev = f.severity.value if isinstance(f.severity, Severity) else str(f.severity)
        weight = _SEVERITY_WEIGHTS.get(sev, 2.0)
        score += weight * max(0.4, min(1.0, float(f.confidence)))
    bounded = round(min(100.0, score), 1)
    if bounded < 10.0:
        grade = "A"
    elif bounded < 25.0:
        grade = "B"
    elif bounded < 45.0:
        grade = "C"
    elif bounded < 70.0:
        grade = "D"
    else:
        grade = "F"
    return bounded, grade


def render_markdown_report(scan: dict[str, Any]) -> str:
    """Render a clean defensive Markdown report for a completed scan."""
    summary = scan.get("summary") or {}
    findings = scan.get("findings") or []
    plans = scan.get("remediation_plans") or []
    lines = [
        "# CyberGuard Multi-Agent AI — Defensive Security Report",
        "",
        f"- **Run ID:** `{scan.get('run_id', '')}`",
        f"- **Target:** `{scan.get('target', '')}`",
        f"- **Mode:** `{scan.get('mode', '')}`",
        f"- **Status:** `{scan.get('status', '')}`",
        f"- **Risk Score:** **{scan.get('risk_score', 0.0)} / 100** (Grade **{summary.get('grade', 'A')}**)",
        f"- **Domains:** {', '.join(scan.get('domains', []))}",
        f"- **Provider:** `{scan.get('provider', 'offline')}`",
        f"- **Generated:** `{scan.get('completed_at') or scan.get('created_at', '')}`",
        "",
        "## Executive Summary",
        "",
        str(summary.get("executive_summary", "Defensive assessment completed.")),
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("_No findings were emitted during this scan._")
        lines.append("")
    else:
        lines.append("| Severity | Rule ID | Title | Domain | Verdict | Location |")
        lines.append("|----------|---------|-------|--------|---------|----------|")
        for f in findings:
            lines.append(
                f"| {f.get('severity', '')} | `{f.get('rule_id', '')}` | "
                f"{str(f.get('title', '')).replace('|', '/')} | {f.get('domain', '')} | "
                f"{f.get('verdict', '')} | `{str(f.get('location', '')).replace('|', '/')}` |"
            )
        lines.append("")

    if plans:
        lines.append("## Draft-Only Remediation Playbooks")
        lines.append("")
        lines.append("> **Safety Notice:** All remediations below are **draft-only** and require human review before applying.")
        lines.append("")
        for p in plans:
            lines.append(f"### [{p.get('priority', 'MEDIUM')}] {p.get('title', '')} (`{p.get('rule_id', '')}`)")
            lines.append("")
            lines.append(str(p.get("summary", "")))
            if p.get("config_snippet"):
                lines.extend(["", "```text", str(p["config_snippet"]), "```"])
            if p.get("verification_step"):
                lines.append(f"- **Verify:** {p['verification_step']}")
            if p.get("rollback_note"):
                lines.append(f"- **Rollback:** {p['rollback_note']}")
            lines.append("")

    gaps = summary.get("telemetry_gaps") or []
    if gaps:
        lines.append("## Telemetry Gaps & Blocked Checks")
        lines.append("")
        for g in gaps:
            lines.append(f"- **{g.get('domain', '')} / `{g.get('check', '')}`:** {g.get('reason', '')}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"


class ReporterAgent(BaseAgent):
    """Deduplicates findings, scores risk, and creates draft-only RemediationPlans."""

    name = "reporter_agent"
    stage = "reporting"
    role = "Remediation & Reporting Advisor"

    def run(self, context: AgentContext) -> AgentResult:
        # 1. Deduplicate findings preserving first occurrence
        deduped: list[Finding] = []
        seen: set[tuple[str, str, str]] = set()
        for f in context.findings:
            key = (f.rule_id, f.location, f.title)
            if key in seen:
                continue
            seen.add(key)
            deduped.append(f)
        context.findings = deduped

        # 2. Risk score & grade
        risk_score, grade = compute_risk_score(deduped)
        context.risk_score = risk_score
        context.grade = grade

        # 3. Severity & verdict counts
        sev_counts: dict[str, int] = {}
        verdict_counts: dict[str, int] = {}
        domain_counts: dict[str, int] = {}
        for f in deduped:
            sv = f.severity.value if isinstance(f.severity, Severity) else str(f.severity)
            vd = f.verdict.value if isinstance(f.verdict, ValidationVerdict) else str(f.verdict)
            dm = f.domain if isinstance(f.domain, str) else f.domain.value
            sev_counts[sv] = sev_counts.get(sv, 0) + 1
            verdict_counts[vd] = verdict_counts.get(vd, 0) + 1
            domain_counts[dm] = domain_counts.get(dm, 0) + 1

        # 4. Optionally enrich findings with standalone offline model guidance
        classifier = getattr(context.llm, "classify_finding", None)
        enriched_count = 0
        if callable(classifier):
            for f in deduped:
                query = f"{f.rule_id} {f.title} {f.description} {f.evidence}".strip()
                try:
                    pred = classifier(query)
                except Exception:
                    pred = None
                if not isinstance(pred, dict):
                    continue
                dom_conf = float(pred.get("domain_confidence", 0.0) or 0.0)
                if dom_conf < 0.45:
                    continue
                f.metadata["standalone_model"] = {
                    "domain": pred.get("domain"),
                    "domain_confidence": round(dom_conf, 4),
                    "severity": pred.get("severity"),
                    "severity_confidence": round(float(pred.get("severity_confidence", 0.0) or 0.0), 4),
                    "category": pred.get("category"),
                    "remediation": pred.get("remediation", ""),
                    "similar_cases": (pred.get("similar_cases") or [])[:3],
                }
                enriched_count += 1

        # 5. Generate draft-only RemediationPlan objects (NEVER auto-applied)
        plans: list[RemediationPlan] = []
        for f in deduped:
            vd = f.verdict.value if isinstance(f.verdict, ValidationVerdict) else str(f.verdict)
            if vd == ValidationVerdict.FALSE_POSITIVE.value:
                continue
            model_info = f.metadata.get("standalone_model") if isinstance(f.metadata, dict) else None
            model_hint = ""
            if isinstance(model_info, dict):
                model_hint = str(model_info.get("remediation") or "").strip()
            snippet, verify, rollback = _SNIPPETS.get(
                f.rule_id,
                (
                    f"# Draft review for {f.rule_id}\n# {f.remediation or model_hint or 'Review component configuration.'}",
                    "Re-run CyberGuard defensive scan after applying approved change.",
                    "Revert configuration change from backup/version control if unexpected behavior occurs.",
                ),
            )
            steps = [
                f"Confirm finding evidence at `{f.location}` in a change window.",
                f.remediation or model_hint or "Apply least-privilege defensive hardening.",
                "Validate functionality and confirm finding no longer triggers.",
            ]
            if model_hint and model_hint != (f.remediation or ""):
                cat = model_info.get("category") or "general" if isinstance(model_info, dict) else "general"
                steps.append(f"Standalone model guidance ({cat}): {model_hint}")
            plan = RemediationPlan(
                finding_id=f.id,
                rule_id=f.rule_id,
                title=f"Remediate: {f.title}",
                priority=f.severity,  # type: ignore[arg-type]
                draft_only=True,
                requires_human_change_approval=True,
                summary=f.remediation or model_hint or f.description or f"Review and harden {f.location}.",
                steps=steps,
                config_snippet=snippet,
                verification_step=verify,
                rollback_note=rollback,
                references=list(f.framework_refs),
            )
            plans.append(plan)
        context.remediation_plans = plans

        # 5. Executive summary (deterministic offline or optional LLM narrative)
        confirmed = verdict_counts.get(ValidationVerdict.CONFIRMED.value, 0)
        blocked = verdict_counts.get(ValidationVerdict.INCONCLUSIVE_BLOCKED.value, 0)
        exec_summary = (
            f"Defensive assessment of '{context.request.target}' ({context.request.mode} mode) "
            f"produced {len(deduped)} unique finding(s) across {len(domain_counts)} active domain(s) "
            f"(confirmed={confirmed}, blocked={blocked}, gaps={len(context.telemetry_gaps)}). "
            f"Overall risk score: {risk_score}/100 (Grade {grade}). "
            f"Generated {len(plans)} draft-only remediation playbook(s) requiring human approval."
        )
        context.executive_summary = exec_summary

        return AgentResult(
            agent=self.name,
            stage=self.stage,
            ok=True,
            findings=[],
            summary=exec_summary,
            metadata={
                "risk_score": risk_score,
                "grade": grade,
                "findings_count": len(deduped),
                "severity_breakdown": sev_counts,
                "verdict_breakdown": verdict_counts,
                "domain_breakdown": domain_counts,
                "remediation_plans_count": len(plans),
                "standalone_enriched_count": enriched_count,
            },
        )
