"""Base contracts and shared runtime context for defensive CyberGuard agents."""

from __future__ import annotations

import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from app.config import Settings
from app.db import Database
from app.engine.learning import LearningEngine
from app.engine.llm_provider import LLMProvider
from app.schemas import (
    AgentEvent,
    Domain,
    Finding,
    ProvenanceTag,
    RemediationPlan,
    RunStatus,
    ScanRequest,
    Severity,
    ValidationVerdict,
)
from app.security.audit_log import AuditLog
from app.security.egress_gateway import EgressGateway
from app.security.scope_guard import ScopeGuard

EventEmitter = Callable[[AgentEvent], None]


@dataclass
class AgentContext:
    """Shared execution context passed sequentially across the defensive agent pipeline."""

    run_id: str
    request: ScanRequest
    settings: Settings
    db: Database
    audit_log: AuditLog
    scope_guard: ScopeGuard
    egress_gateway: EgressGateway
    learning: LearningEngine
    llm: LLMProvider
    emit_fn: EventEmitter | None = None
    abort_event: threading.Event = field(default_factory=threading.Event)

    max_steps: int = 12
    step_count: int = 0
    timeout_sec: int = 120
    start_monotonic: float = field(default_factory=time.monotonic)
    status: RunStatus = RunStatus.RUNNING

    # Shared telemetry gathered by agents
    os_info: dict[str, Any] = field(default_factory=dict)
    listening_ports: list[dict[str, Any]] = field(default_factory=list)
    http_headers: dict[str, str] = field(default_factory=dict)
    raw_set_cookies: list[str] = field(default_factory=list)
    tls_info: dict[str, Any] = field(default_factory=dict)

    # Accumulated outputs
    findings: list[Finding] = field(default_factory=list)
    remediation_plans: list[RemediationPlan] = field(default_factory=list)
    telemetry_gaps: list[dict[str, str]] = field(default_factory=list)
    blocked_checks: list[dict[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    # Provenance & anti-poisoning flags
    touched_untrusted: bool = False
    injection_suspected: bool = False
    injection_indicators: list[str] = field(default_factory=list)

    # Reporter & Critic outputs
    risk_score: float = 0.0
    grade: str = "A"
    executive_summary: str = ""
    mistakes_logged: list[dict[str, Any]] = field(default_factory=list)
    learning_updates: list[dict[str, Any]] = field(default_factory=list)

    def should_abort(self) -> bool:
        return self.abort_event.is_set()

    def is_timed_out(self) -> bool:
        return (time.monotonic() - self.start_monotonic) >= float(self.timeout_sec)

    def consume_step(self) -> bool:
        """Increment step counter and return False if max_steps budget is exhausted."""
        if self.step_count >= self.max_steps:
            return False
        self.step_count += 1
        return True

    def emit(
        self,
        event_type: str,
        agent: str,
        *,
        stage: str = "",
        message: str = "",
        data: dict[str, Any] | None = None,
    ) -> AgentEvent:
        evt = AgentEvent(
            scan_id=self.run_id,
            event_type=event_type,
            agent=agent,
            stage=stage,
            step=self.step_count,
            message=message,
            data=data or {},
        )
        if self.emit_fn is not None:
            self.emit_fn(evt)
        return evt

    def record_gap(self, domain: str, check: str, reason: str) -> None:
        self.telemetry_gaps.append({"domain": domain, "check": check, "reason": reason})

    def record_blocked(self, domain: str, check: str, reason: str) -> None:
        self.blocked_checks.append({"domain": domain, "check": check, "reason": reason})

    def mark_untrusted(self, *, injection_suspected: bool = False, indicators: list[str] | None = None) -> None:
        self.touched_untrusted = True
        if injection_suspected:
            self.injection_suspected = True
            for ind in indicators or []:
                if ind not in self.injection_indicators:
                    self.injection_indicators.append(ind)


@dataclass
class AgentResult:
    """Structured result returned by every defensive agent."""

    agent: str
    stage: str
    ok: bool = True
    findings: list[Finding] = field(default_factory=list)
    summary: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


class BaseAgent(ABC):
    """Abstract base class for all strictly defensive CyberGuard agents."""

    name: str = "base"
    stage: str = "base"
    role: str = "Defensive Security Agent"

    def make_finding(
        self,
        context: AgentContext,
        *,
        rule_id: str,
        title: str,
        domain: Domain,
        severity: Severity,
        confidence: float = 0.75,
        description: str = "",
        evidence: str = "",
        location: str = "",
        remediation: str = "",
        verdict: ValidationVerdict = ValidationVerdict.PENDING,
        validation_method: str = "",
        provenance: ProvenanceTag = ProvenanceTag.TRUSTED_INTERNAL,
        framework_refs: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> Finding:
        finding = Finding(
            scan_id=context.run_id,
            rule_id=rule_id,
            title=title,
            domain=domain,
            severity=severity,
            confidence=max(0.0, min(1.0, float(confidence))),
            description=description,
            evidence=evidence[:1000],
            location=location[:300],
            remediation=remediation,
            verdict=verdict,
            validation_method=validation_method,
            provenance=provenance,
            framework_refs=framework_refs or [],
            metadata=metadata or {},
        )
        return finding

    def emit_finding(self, context: AgentContext, finding: Finding) -> None:
        context.emit(
            "finding",
            self.name,
            stage=self.stage,
            message=f"[{finding.severity}] {finding.title}",
            data={
                "finding_id": finding.id,
                "rule_id": finding.rule_id,
                "domain": finding.domain,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "location": finding.location,
            },
        )

    @abstractmethod
    def run(self, context: AgentContext) -> AgentResult:
        """Execute read-only defensive checks and return an AgentResult."""
