"""Defensive Network Security Agent: active declarative port rules, firewall config & log analysis."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from app.engine.agents.base import AgentContext, AgentResult, BaseAgent
from app.engine.agents.os_agent import discover_listening_ports
from app.schemas import Domain, MatchType, ProvenanceTag, Severity
from app.security.egress_gateway import is_ip_blocked
from app.security.sanitizer import wrap_untrusted

_ALLOW_ANY_RE = re.compile(
    r"(?:allow|accept|permit)\s+.*?(?:0\.0\.0\.0/0|::/0|\bany\b)",
    re.IGNORECASE,
)
_LEGACY_PROTO_RE = re.compile(
    r"\b(?:telnet|ftp|rsh|rlogin|http://)\b",
    re.IGNORECASE,
)
_AUTH_FAIL_RE = re.compile(
    r"(?:failed\s+password|authentication\s+failure|invalid\s+user|401\s+unauthorized|login\s+failed)",
    re.IGNORECASE,
)
_SCANNER_UA_RE = re.compile(
    r"\b(?:sqlmap|nikto|masscan|zgrab|dirbuster|gobuster|wpscan|acunetix)\b",
    re.IGNORECASE,
)
_ERROR_BURST_RE = re.compile(r"\b(?:500|502|503|403|429)\b")


class NetworkAgent(BaseAgent):
    """Evaluates active declarative network rules, firewall configs, logs, and SSRF posture."""

    name = "network_agent"
    stage = "network_audit"
    role = "Network Security Analyst"

    def run(self, context: AgentContext) -> AgentResult:
        findings = []
        active_rules = context.learning.get_active_rules()
        net_rules = [r for r in active_rules if r.get("domain") == Domain.NETWORK.value]

        if not context.listening_ports:
            context.listening_ports = discover_listening_ports()

        # 1. Evaluate ONLY enabled declarative network rules against listening sockets
        for rule in net_rules:
            mtype = rule.get("match_type")
            pattern = rule.get("pattern") or {}
            sev = Severity(str(rule.get("severity", "MEDIUM")).upper())
            conf = float(rule.get("confidence", 0.75))

            if mtype == MatchType.LISTENING_PORT_WILDCARD.value:
                addrs = set(pattern.get("addresses", ["0.0.0.0", "::"]))
                ignore = {int(p) for p in pattern.get("ignore_ports", [])}
                for sock in context.listening_ports:
                    port = int(sock.get("port", 0))
                    addr = str(sock.get("addr", ""))
                    if addr in addrs and port not in ignore:
                        f = self.make_finding(
                            context,
                            rule_id=rule["rule_id"],
                            title=f"{rule['title']} (port {port})",
                            domain=Domain.NETWORK,
                            severity=sev,
                            confidence=conf,
                            description=rule.get("description", ""),
                            evidence=f"{sock.get('proto', 'tcp')} {addr}:{port} LISTEN",
                            location=f"{addr}:{port}",
                            remediation=rule.get("remediation", ""),
                            framework_refs=rule.get("framework_refs", []),
                            metadata={"category": "local_network", "addr": addr, "port": port},
                        )
                        findings.append(f)
                        self.emit_finding(context, f)

            elif mtype == MatchType.RISKY_PORT.value:
                risky_ports = {int(p) for p in pattern.get("ports", [])}
                for sock in context.listening_ports:
                    port = int(sock.get("port", 0))
                    addr = str(sock.get("addr", ""))
                    if port in risky_ports:
                        f = self.make_finding(
                            context,
                            rule_id=rule["rule_id"],
                            title=f"{rule['title']} (port {port})",
                            domain=Domain.NETWORK,
                            severity=sev,
                            confidence=conf,
                            description=rule.get("description", ""),
                            evidence=f"{sock.get('proto', 'tcp')} {addr}:{port} LISTEN",
                            location=f"{addr}:{port}",
                            remediation=rule.get("remediation", ""),
                            framework_refs=rule.get("framework_refs", []),
                            metadata={"category": "local_network", "addr": addr, "port": port},
                        )
                        findings.append(f)
                        self.emit_finding(context, f)

        # 2. Target IP / SSRF boundary awareness
        target = context.request.target.strip()
        ssrf_note = self._check_target_boundary(target)
        if ssrf_note:
            context.notes.append(ssrf_note)

        # 3. Pasted firewall/config text analysis (sanitized)
        if context.request.config_text and context.request.config_text.strip():
            findings.extend(self._analyze_config_text(context, context.request.config_text))

        # 4. Pasted log metadata analysis (defensive detection only, sanitized)
        if context.request.log_text and context.request.log_text.strip():
            findings.extend(self._analyze_log_text(context, context.request.log_text))

        summary = (
            f"Evaluated {len(net_rules)} active network rule(s) over {len(context.listening_ports)} socket(s); "
            f"emitted {len(findings)} finding(s)."
        )
        return AgentResult(
            agent=self.name,
            stage=self.stage,
            ok=True,
            findings=findings,
            summary=summary,
            metadata={
                "active_rules_evaluated": len(net_rules),
                "sockets_inspected": len(context.listening_ports),
            },
        )

    def _check_target_boundary(self, target: str) -> str:
        clean = target.replace("http://", "").replace("https://", "").split("/", 1)[0].split(":", 1)[0]
        try:
            ip = ipaddress.ip_address(clean)
            if ip.is_loopback:
                return f"Target {clean} is loopback (TIER_0_OFFLINE)."
            blocked, reason = is_ip_blocked(clean, allow_loopback=False)
            if blocked:
                return f"Target {clean} falls in SSRF-restricted range ({reason})."
        except ValueError:
            pass
        return f"Target {clean} classified for defensive boundary review."

    def _analyze_config_text(self, context: AgentContext, raw_text: str) -> list[Any]:
        sanitized = wrap_untrusted(raw_text)
        if sanitized.injection_suspected:
            context.mark_untrusted(
                injection_suspected=True,
                indicators=sanitized.matched_indicators,
            )
            f_inj = self.make_finding(
                context,
                rule_id="SEC_PROMPT_INJECTION_INDICATOR",
                title="Prompt-Injection Indicator Detected in Supplied Config Text",
                domain=Domain.NETWORK,
                severity=Severity.MEDIUM,
                confidence=0.80,
                description="Untrusted input contained instruction-override phrases. Data was isolated via nonce XML spotlighting.",
                evidence=f"Indicators: {', '.join(sanitized.matched_indicators)}",
                location="input:config_text",
                remediation="Treat pasted configs/logs strictly as untrusted data; inspect origin.",
                provenance=ProvenanceTag.UNTRUSTED_EXTERNAL,
                framework_refs=["OWASP-LLM01"],
                metadata={"category": "prompt_injection"},
            )
            self.emit_finding(context, f_inj)
            results = [f_inj]
        else:
            results = []

        text = sanitized.text
        lines = text.splitlines()
        permissive_lines = [
            (idx + 1, line.strip()[:140])
            for idx, line in enumerate(lines)
            if not line.strip().startswith("#") and _ALLOW_ANY_RE.search(line)
        ]
        if permissive_lines:
            sample = "; ".join(f"L{ln}: {txt}" for ln, txt in permissive_lines[:3])
            f = self.make_finding(
                context,
                rule_id="NET_FW_OVERLY_PERMISSIVE",
                title="Overly Permissive Firewall/ACL Allow Rule",
                domain=Domain.NETWORK,
                severity=Severity.HIGH,
                confidence=0.84,
                description="Firewall or ACL configuration allows traffic from any source (0.0.0.0/0, ::/0, or any).",
                evidence=sample,
                location="input:config_text",
                remediation="Restrict allow rules to explicit source CIDRs, ports, and protocols following least privilege.",
                framework_refs=["NIST-SC-7", "CIS-Control-4"],
                metadata={"category": "firewall_config", "match_count": len(permissive_lines)},
            )
            results.append(f)
            self.emit_finding(context, f)

        legacy_lines = [
            (idx + 1, line.strip()[:140])
            for idx, line in enumerate(lines)
            if not line.strip().startswith("#") and _LEGACY_PROTO_RE.search(line)
        ]
        if legacy_lines:
            sample = "; ".join(f"L{ln}: {txt}" for ln, txt in legacy_lines[:3])
            f = self.make_finding(
                context,
                rule_id="NET_LEGACY_CLEARTEXT_RULE",
                title="Cleartext Legacy Protocol Referenced in Network Config",
                domain=Domain.NETWORK,
                severity=Severity.MEDIUM,
                confidence=0.78,
                description="Configuration references cleartext protocols (telnet, ftp, rsh, rlogin, or plain HTTP).",
                evidence=sample,
                location="input:config_text",
                remediation="Replace cleartext protocols with SSH, SFTP/FTPS, and HTTPS (TLS 1.2+).",
                framework_refs=["OWASP-A02:2021", "NIST-SC-8"],
                metadata={"category": "firewall_config"},
            )
            results.append(f)
            self.emit_finding(context, f)

        if len(lines) >= 3 and re.search(r"\b(?:allow|accept|permit|iptables|ufw|nft)\b", text, re.IGNORECASE):
            if not re.search(r"\b(?:default\s+(?:deny|drop)|deny\s+incoming|-P\s+INPUT\s+DROP)\b", text, re.IGNORECASE):
                f = self.make_finding(
                    context,
                    rule_id="NET_FW_MISSING_DEFAULT_DENY",
                    title="Missing Default-Deny Firewall Policy",
                    domain=Domain.NETWORK,
                    severity=Severity.MEDIUM,
                    confidence=0.70,
                    description="Supplied firewall ruleset does not explicitly declare a default-deny inbound policy.",
                    evidence="No 'default deny', 'default drop', or 'INPUT DROP' policy detected.",
                    location="input:config_text",
                    remediation="Add an explicit default-deny inbound rule after required allow rules.",
                    framework_refs=["NIST-SC-7", "CIS-Control-4"],
                    metadata={"category": "firewall_config"},
                )
                results.append(f)
                self.emit_finding(context, f)
        return results

    def _analyze_log_text(self, context: AgentContext, raw_text: str) -> list[Any]:
        sanitized = wrap_untrusted(raw_text)
        results = []
        if sanitized.injection_suspected:
            context.mark_untrusted(
                injection_suspected=True,
                indicators=sanitized.matched_indicators,
            )
            f_inj = self.make_finding(
                context,
                rule_id="SEC_PROMPT_INJECTION_INDICATOR",
                title="Prompt-Injection Indicator Detected in Supplied Log Text",
                domain=Domain.NETWORK,
                severity=Severity.MEDIUM,
                confidence=0.80,
                description="Log data contained instruction-override phrases. Isolated as untrusted telemetry.",
                evidence=f"Indicators: {', '.join(sanitized.matched_indicators)}",
                location="input:log_text",
                remediation="Ensure log parsers never concatenate raw log lines into LLM system prompts.",
                provenance=ProvenanceTag.UNTRUSTED_EXTERNAL,
                framework_refs=["OWASP-LLM01"],
                metadata={"category": "prompt_injection"},
            )
            results.append(f_inj)
            self.emit_finding(context, f_inj)

        lines = sanitized.text.splitlines()
        auth_fails = [ln for ln in lines if _AUTH_FAIL_RE.search(ln)]
        if len(auth_fails) >= 3:
            f = self.make_finding(
                context,
                rule_id="NET_LOG_AUTH_FAILURE_BURST",
                title=f"Repeated Authentication Failures Detected ({len(auth_fails)} events)",
                domain=Domain.NETWORK,
                severity=Severity.HIGH if len(auth_fails) >= 5 else Severity.MEDIUM,
                confidence=0.82,
                description="Log metadata indicates repeated authentication failures suggestive of credential-stuffing or brute-force attempts.",
                evidence=f"Matched {len(auth_fails)} auth-failure lines. Sample: {auth_fails[0][:120]}",
                location="input:log_text",
                remediation="Enable rate limiting, fail2ban/IP lockout, MFA, and alerting on repeated failures.",
                framework_refs=["OWASP-A07:2021", "NIST-AC-7"],
                metadata={"category": "log_anomaly", "count": len(auth_fails)},
            )
            results.append(f)
            self.emit_finding(context, f)

        scanner_hits = [ln for ln in lines if _SCANNER_UA_RE.search(ln)]
        if scanner_hits:
            f = self.make_finding(
                context,
                rule_id="NET_LOG_SCANNER_USER_AGENT",
                title="Known Automated Scanner User-Agent in Logs",
                domain=Domain.NETWORK,
                severity=Severity.LOW,
                confidence=0.76,
                description="Web/proxy logs contain signatures associated with automated scanning tools.",
                evidence=f"Matched {len(scanner_hits)} line(s). Sample: {scanner_hits[0][:120]}",
                location="input:log_text",
                remediation="Confirm whether scanning was authorized; tighten WAF/rate-limiting rules if unexpected.",
                framework_refs=["NIST-SI-4"],
                metadata={"category": "log_anomaly", "count": len(scanner_hits)},
            )
            results.append(f)
            self.emit_finding(context, f)

        err_burst = [ln for ln in lines if _ERROR_BURST_RE.search(ln)]
        if len(err_burst) >= 10:
            f = self.make_finding(
                context,
                rule_id="NET_LOG_ERROR_STATUS_BURST",
                title=f"Elevated HTTP Error/Throttle Status Count ({len(err_burst)} events)",
                domain=Domain.NETWORK,
                severity=Severity.LOW,
                confidence=0.68,
                description="High count of 403/429/5xx statuses may indicate probing, misconfiguration, or service stress.",
                evidence=f"{len(err_burst)} error/throttle lines detected in supplied log snippet.",
                location="input:log_text",
                remediation="Correlate status spikes with application logs and upstream traffic volume.",
                framework_refs=["NIST-SI-4"],
                metadata={"category": "log_anomaly", "count": len(err_burst)},
            )
            results.append(f)
            self.emit_finding(context, f)

        return results
