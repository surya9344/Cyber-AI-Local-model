"""Passive Web AppSec Agent: header parsing, TLS posture, declarative rules, and empty-header guard."""

from __future__ import annotations

import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from app.engine.agents.base import AgentContext, AgentResult, BaseAgent
from app.engine.learning import validate_regex_bounded
from app.schemas import Domain, MatchType, ProvenanceTag, RiskTier, Severity
from app.security.sanitizer import wrap_untrusted


def parse_headers_text(raw: str) -> tuple[dict[str, str], list[str]]:
    """Parse raw HTTP header text into lowercase dict plus list of Set-Cookie values."""
    headers: dict[str, str] = {}
    set_cookies: list[str] = []
    if not raw or not raw.strip():
        return headers, set_cookies
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.upper().startswith("HTTP/"):
            continue
        if ":" not in stripped:
            continue
        name, val = stripped.split(":", 1)
        key = name.strip().lower()
        value = val.strip()
        if not key:
            continue
        if key == "set-cookie":
            set_cookies.append(value)
        headers[key] = value
    return headers, set_cookies


class WebAppSecAgent(BaseAgent):
    """Performs strictly passive HTTP header, CORS, cookie, and TLS posture analysis."""

    name = "web_agent"
    stage = "webapp_passive"
    role = "Web AppSec Analyst"

    def run(self, context: AgentContext) -> AgentResult:
        findings = []
        active_rules = context.learning.get_active_rules()
        web_rules = [r for r in active_rules if r.get("domain") == Domain.WEBAPP.value]

        # 1. Gather headers passively from pasted headers_text first
        if context.request.headers_text and context.request.headers_text.strip():
            sanitized = wrap_untrusted(context.request.headers_text)
            if sanitized.injection_suspected:
                context.mark_untrusted(
                    injection_suspected=True,
                    indicators=sanitized.matched_indicators,
                )
            parsed_h, cookies = parse_headers_text(sanitized.text)
            context.http_headers.update(parsed_h)
            context.raw_set_cookies.extend(cookies)
        elif context.request.mode in {"passive", "full"} and context.request.target.startswith(("http://", "https://")):
            self._attempt_passive_fetch(context)

        # 2. Optional read-only TLS check if target is HTTPS and mode allows passive external check
        if context.request.mode in {"passive", "full"} and context.request.target.startswith("https://"):
            self._attempt_tls_check(context)

        # 3. CRITICAL INVARIANT: empty headers skip missing-header rules and log telemetry_gap
        has_headers = bool(context.http_headers)
        if not has_headers:
            context.record_gap(
                "webapp",
                "http_headers",
                "No HTTP headers available (offline mode or fetch skipped/blocked); header rules skipped to prevent false positives.",
            )

        evaluated_count = 0
        for rule in web_rules:
            mtype = rule.get("match_type")
            pattern = rule.get("pattern") or {}
            sev = Severity(str(rule.get("severity", "MEDIUM")).upper())
            conf = float(rule.get("confidence", 0.75))

            if mtype == MatchType.MISSING_HEADER.value:
                if not has_headers:
                    continue
                evaluated_count += 1
                target_h = str(pattern.get("header", "")).lower()
                if target_h and target_h not in context.http_headers:
                    f = self.make_finding(
                        context,
                        rule_id=rule["rule_id"],
                        title=rule["title"],
                        domain=Domain.WEBAPP,
                        severity=sev,
                        confidence=conf,
                        description=rule.get("description", ""),
                        evidence=f"Header '{target_h}' absent from {len(context.http_headers)} inspected HTTP response header(s).",
                        location=context.request.target,
                        remediation=rule.get("remediation", ""),
                        framework_refs=rule.get("framework_refs", []),
                        metadata={"category": "web_headers", "header": target_h},
                    )
                    findings.append(f)
                    self.emit_finding(context, f)

            elif mtype == MatchType.HEADER_VALUE_REGEX_BOUNDED.value:
                if not has_headers:
                    continue
                evaluated_count += 1
                target_h = str(pattern.get("header", "")).lower()
                regex = str(pattern.get("regex", ""))
                ok, err = validate_regex_bounded(regex)
                if not ok:
                    context.record_gap("webapp", f"rule_regex:{rule['rule_id']}", err or "invalid_regex")
                    continue
                values = (
                    context.raw_set_cookies
                    if target_h == "set-cookie" and context.raw_set_cookies
                    else ([context.http_headers[target_h]] if target_h in context.http_headers else [])
                )
                for val in values:
                    if re.search(regex, val):
                        # Redact cookie values in evidence
                        ev = (
                            f"set-cookie attribute check failed ({val.split('=', 1)[0]}=<redacted>)"
                            if target_h == "set-cookie"
                            else f"{target_h}: {val[:160]}"
                        )
                        f = self.make_finding(
                            context,
                            rule_id=rule["rule_id"],
                            title=rule["title"],
                            domain=Domain.WEBAPP,
                            severity=sev,
                            confidence=conf,
                            description=rule.get("description", ""),
                            evidence=ev,
                            location=context.request.target,
                            remediation=rule.get("remediation", ""),
                            framework_refs=rule.get("framework_refs", []),
                            metadata={"category": "web_headers", "header": target_h},
                        )
                        findings.append(f)
                        self.emit_finding(context, f)
                        break

            elif mtype == MatchType.TLS_DAYS_REMAINING_LT.value:
                days = context.tls_info.get("days_remaining")
                if days is None:
                    continue
                evaluated_count += 1
                threshold = int(pattern.get("days", 30))
                if int(days) < threshold:
                    f = self.make_finding(
                        context,
                        rule_id=rule["rule_id"],
                        title=f"{rule['title']} ({days} days left)",
                        domain=Domain.WEBAPP,
                        severity=sev,
                        confidence=conf,
                        description=rule.get("description", ""),
                        evidence=f"Certificate expires in {days} day(s) (threshold: < {threshold} days).",
                        location=context.request.target,
                        remediation=rule.get("remediation", ""),
                        framework_refs=rule.get("framework_refs", []),
                        metadata={"category": "tls", "days_remaining": days},
                    )
                    findings.append(f)
                    self.emit_finding(context, f)

        summary = (
            f"Evaluated {evaluated_count} active web rule(s) "
            f"(headers={len(context.http_headers)}, tls={'yes' if context.tls_info else 'no'}); "
            f"emitted {len(findings)} finding(s)."
        )
        return AgentResult(
            agent=self.name,
            stage=self.stage,
            ok=True,
            findings=findings,
            summary=summary,
            metadata={
                "headers_count": len(context.http_headers),
                "evaluated_rules": evaluated_count,
                "tls_checked": bool(context.tls_info),
            },
        )

    def _attempt_passive_fetch(self, context: AgentContext) -> None:
        url = context.request.target.strip()
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        scope = context.scope_guard.classify_action(url, action="passive_scan", mode=context.request.mode)
        if not scope.allowed:
            context.record_blocked("webapp", "passive_http_fetch", scope.reason)
            return

        # In passive mode against non-loopback targets, fail closed without HITL approval token
        is_local = scope.risk_tier == RiskTier.TIER_0_OFFLINE or host in {"127.0.0.1", "localhost", "::1"}
        if not is_local:
            req = context.scope_guard.create_approval_request(
                target_host=host,
                http_method="HEAD",
                path_prefix=parsed.path or "/",
                risk_tier=RiskTier.TIER_2_PASSIVE,
                scan_id=context.run_id,
                agent=self.name,
                reason_code="passive_header_fetch_requires_hitl",
            )
            context.db.upsert_approval(req.model_dump())
            context.emit(
                "approval_required",
                self.name,
                stage=self.stage,
                message=f"HITL approval required before passive fetch to {host}",
                data=req.model_dump(),
            )
            context.record_blocked("webapp", "passive_http_fetch", "hitl_approval_required")
            return

        # Local/loopback safe passive fetch through EgressGateway
        decision = context.egress_gateway.check_request(url, method="HEAD", allow_loopback=True, resolve_dns=True)
        if not decision.allowed:
            context.record_blocked("webapp", "passive_http_fetch", decision.reason)
            return

        resp = context.egress_gateway.fetch(url, method="HEAD", allow_loopback=True, timeout_sec=10)
        if resp.get("ok") and resp.get("headers"):
            context.mark_untrusted(injection_suspected=False)
            for k, v in resp["headers"].items():
                kl = str(k).lower()
                if kl == "set-cookie":
                    context.raw_set_cookies.append(str(v))
                context.http_headers[kl] = str(v)
        else:
            context.record_gap("webapp", "passive_http_fetch", str(resp.get("error", "fetch_failed")))

    def _attempt_tls_check(self, context: AgentContext) -> None:
        url = context.request.target.strip()
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        port = parsed.port or 443
        if not host:
            return
        scope = context.scope_guard.classify_action(url, action="passive_scan", mode=context.request.mode)
        if not scope.allowed:
            context.record_blocked("webapp", "tls_cert_inspect", scope.reason)
            return
        if host not in {"127.0.0.1", "localhost", "::1"}:
            context.record_blocked("webapp", "tls_cert_inspect", "external_tls_requires_hitl")
            return
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert: dict[str, Any] = ssock.getpeercert() or {}
            not_after = cert.get("notAfter")
            if not_after:
                exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (exp - datetime.now(timezone.utc)).days
                context.tls_info = {
                    "host": host,
                    "port": port,
                    "not_after": exp.isoformat(),
                    "days_remaining": days,
                    "provenance": ProvenanceTag.TRUSTED_INTERNAL.value,
                }
        except Exception as exc:
            context.record_gap("webapp", "tls_cert_inspect", f"tls_check_unavailable: {exc}")
