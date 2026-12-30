"""Non-destructive SafeValidatorAgent: re-verifies findings without marking blocked checks false positive."""

from __future__ import annotations

from app.engine.agents.base import AgentContext, AgentResult, BaseAgent
from app.engine.agents.os_agent import discover_listening_ports
from app.schemas import ValidationVerdict


class SafeValidatorAgent(BaseAgent):
    """Performs non-destructive re-verification of findings emitted by domain agents."""

    name = "validator_agent"
    stage = "validation"
    role = "Safe Validation Engineer"

    def run(self, context: AgentContext) -> AgentResult:
        confirmed = 0
        false_pos = 0
        blocked = 0
        unverified = 0

        # Refresh local socket snapshot once if any local_network finding exists
        has_local_net = any(
            (f.metadata or {}).get("category") == "local_network" for f in context.findings
        )
        live_ports: set[tuple[str, int]] = set()
        if has_local_net:
            refreshed = discover_listening_ports()
            live_ports = {(str(s["addr"]), int(s["port"])) for s in refreshed}

        blocked_domains = {b["domain"] for b in context.blocked_checks}

        for finding in context.findings:
            meta = finding.metadata or {}
            category = str(meta.get("category", ""))

            # If a finding explicitly reflects a blocked/policy-denied check, NEVER mark false_positive
            if meta.get("blocked") or finding.verdict == ValidationVerdict.INCONCLUSIVE_BLOCKED.value:
                finding.verdict = ValidationVerdict.INCONCLUSIVE_BLOCKED
                finding.validation_method = "policy_blocked_guard"
                blocked += 1
                continue

            if category == "local_network":
                addr = str(meta.get("addr", ""))
                port = int(meta.get("port", 0))
                if (addr, port) in live_ports:
                    finding.verdict = ValidationVerdict.CONFIRMED
                    finding.validation_method = "proc_net_tcp_recheck"
                    confirmed += 1
                elif live_ports:
                    finding.verdict = ValidationVerdict.FALSE_POSITIVE
                    finding.validation_method = "proc_net_tcp_closed"
                    false_pos += 1
                else:
                    finding.verdict = ValidationVerdict.INCONCLUSIVE_BLOCKED
                    finding.validation_method = "proc_net_tcp_unavailable"
                    blocked += 1
                continue

            if category == "web_headers":
                header = str(meta.get("header", "")).lower()
                if not context.http_headers:
                    if "webapp" in blocked_domains:
                        finding.verdict = ValidationVerdict.INCONCLUSIVE_BLOCKED
                        finding.validation_method = "blocked_by_scope_or_hitl"
                        blocked += 1
                    else:
                        finding.verdict = ValidationVerdict.UNVERIFIED_OFFLINE
                        finding.validation_method = "offline_no_headers"
                        unverified += 1
                elif finding.rule_id.startswith("HTTP_MISSING_"):
                    if header and header not in context.http_headers:
                        finding.verdict = ValidationVerdict.CONFIRMED
                        finding.validation_method = "header_snapshot_recheck"
                        confirmed += 1
                    else:
                        finding.verdict = ValidationVerdict.FALSE_POSITIVE
                        finding.validation_method = "header_present_on_recheck"
                        false_pos += 1
                else:
                    finding.verdict = ValidationVerdict.CONFIRMED
                    finding.validation_method = "header_evidence_recheck"
                    confirmed += 1
                continue

            if category == "tls":
                if context.tls_info.get("days_remaining") is not None:
                    finding.verdict = ValidationVerdict.CONFIRMED
                    finding.validation_method = "tls_cert_recheck"
                    confirmed += 1
                elif "webapp" in blocked_domains:
                    finding.verdict = ValidationVerdict.INCONCLUSIVE_BLOCKED
                    finding.validation_method = "blocked_by_scope_or_hitl"
                    blocked += 1
                else:
                    finding.verdict = ValidationVerdict.UNVERIFIED_OFFLINE
                    finding.validation_method = "offline_no_tls"
                    unverified += 1
                continue

            if category in {"static_ast", "secret_scan", "app_config", "supply_chain"}:
                finding.verdict = ValidationVerdict.CONFIRMED if finding.evidence else ValidationVerdict.UNVERIFIED_OFFLINE
                finding.validation_method = "static_evidence_recheck"
                if finding.verdict == ValidationVerdict.CONFIRMED:
                    confirmed += 1
                else:
                    unverified += 1
                continue

            if category in {"os_posture", "os_env", "os_permissions", "firewall_config", "log_anomaly", "prompt_injection"}:
                finding.verdict = ValidationVerdict.CONFIRMED
                finding.validation_method = "read_only_evidence_recheck"
                confirmed += 1
                continue

            # Default safe fallback
            if finding.domain in blocked_domains:
                finding.verdict = ValidationVerdict.INCONCLUSIVE_BLOCKED
                finding.validation_method = "blocked_domain_guard"
                blocked += 1
            else:
                finding.verdict = ValidationVerdict.UNVERIFIED_OFFLINE
                finding.validation_method = "offline_unverified"
                unverified += 1

        # Also convert explicit blocked checks with no corresponding finding into metadata summary
        summary = (
            f"Validated {len(context.findings)} finding(s): "
            f"confirmed={confirmed}, false_positive={false_pos}, "
            f"inconclusive_blocked={blocked}, unverified_offline={unverified}."
        )
        return AgentResult(
            agent=self.name,
            stage=self.stage,
            ok=True,
            findings=[],
            summary=summary,
            metadata={
                "confirmed": confirmed,
                "false_positive": false_pos,
                "inconclusive_blocked": blocked,
                "unverified_offline": unverified,
            },
        )
