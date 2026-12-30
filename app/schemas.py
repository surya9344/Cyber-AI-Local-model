"""Pydantic v2 schemas and closed enums for CyberGuard Multi-Agent AI."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str = "") -> str:
    """Generate a compact unique identifier with optional prefix."""
    token = uuid4().hex[:12]
    return f"{prefix}_{token}" if prefix else token


class RiskTier(str, Enum):
    TIER_0_OFFLINE = "TIER_0_OFFLINE"
    TIER_1_INTEL = "TIER_1_INTEL"
    TIER_2_PASSIVE = "TIER_2_PASSIVE"
    TIER_3_ACTIVE = "TIER_3_ACTIVE"
    TIER_4_BLOCKED = "TIER_4_BLOCKED"


class RunStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    AWAITING_HITL = "AWAITING_HITL"
    COMPLETED = "COMPLETED"
    DEGRADED_OFFLINE = "DEGRADED_OFFLINE"
    HALTED_BUDGET = "HALTED_BUDGET"
    ABORTED = "ABORTED"
    FAILED = "FAILED"


class Domain(str, Enum):
    OS = "os"
    NETWORK = "network"
    APP = "app"
    WEBAPP = "webapp"


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ValidationVerdict(str, Enum):
    PENDING = "pending"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    INCONCLUSIVE_BLOCKED = "inconclusive_blocked"
    UNVERIFIED_OFFLINE = "unverified_offline"


class ProvenanceTag(str, Enum):
    TRUSTED_INTERNAL = "TRUSTED_INTERNAL"
    VERIFIED_FEED = "VERIFIED_FEED"
    UNTRUSTED_EXTERNAL = "UNTRUSTED_EXTERNAL"


class MatchType(str, Enum):
    """Closed declarative match types allowed in learned_rules.json."""

    LISTENING_PORT_WILDCARD = "listening_port_wildcard"
    RISKY_PORT = "risky_port"
    MISSING_HEADER = "missing_header"
    TLS_DAYS_REMAINING_LT = "tls_days_remaining_lt"
    HEADER_VALUE_REGEX_BOUNDED = "header_value_regex_bounded"


class MistakeCode(str, Enum):
    """Structured 8-code mistake taxonomy for self-learning."""

    FALSE_POSITIVE_RULE = "FALSE_POSITIVE_RULE"
    FALSE_NEGATIVE_MISS = "FALSE_NEGATIVE_MISS"
    TOOL_SCHEMA_ERROR = "TOOL_SCHEMA_ERROR"
    SCOPE_OR_POLICY_MISREAD = "SCOPE_OR_POLICY_MISREAD"
    HALLUCINATED_IOC_OR_CVE = "HALLUCINATED_IOC_OR_CVE"
    EGRESS_DENIED_DEGRADED = "EGRESS_DENIED_DEGRADED"
    INJECTION_SUSPECTED = "INJECTION_SUSPECTED"
    LATENCY_OR_BUDGET_LOOP = "LATENCY_OR_BUDGET_LOOP"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="ignore", use_enum_values=True)


class Finding(StrictModel):
    id: str = Field(default_factory=lambda: new_id("fnd"))
    scan_id: str = ""
    rule_id: str
    title: str
    domain: Domain
    severity: Severity
    confidence: float = Field(default=0.75, ge=0.0, le=1.0)
    description: str = ""
    evidence: str = ""
    location: str = ""
    remediation: str = ""
    verdict: ValidationVerdict = ValidationVerdict.PENDING
    validation_method: str = ""
    provenance: ProvenanceTag = ProvenanceTag.TRUSTED_INTERNAL
    framework_refs: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)


class RemediationPlan(StrictModel):
    """Draft-only remediation playbook. Never auto-applied."""

    id: str = Field(default_factory=lambda: new_id("rem"))
    finding_id: str
    rule_id: str
    title: str
    priority: Severity = Severity.MEDIUM
    draft_only: bool = True
    requires_human_change_approval: bool = True
    summary: str
    steps: list[str] = Field(default_factory=list)
    config_snippet: str = ""
    verification_step: str = ""
    rollback_note: str = ""
    references: list[str] = Field(default_factory=list)


class MistakeRecord(StrictModel):
    id: str = Field(default_factory=lambda: new_id("mst"))
    timestamp: str = Field(default_factory=utc_now_iso)
    scan_id: str = ""
    code: MistakeCode
    rule_id: str | None = None
    agent: str = "critic"
    severity: Severity = Severity.MEDIUM
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    provenance: ProvenanceTag = ProvenanceTag.TRUSTED_INTERNAL
    quarantined: bool = False


class RuleDefinition(StrictModel):
    rule_id: str
    title: str
    domain: Domain
    category: str = "general"
    match_type: MatchType
    pattern: dict[str, Any] = Field(default_factory=dict)
    severity: Severity = Severity.MEDIUM
    confidence: float = Field(default=0.75, ge=0.30, le=0.98)
    enabled: bool = True
    description: str = ""
    remediation: str = ""
    framework_refs: list[str] = Field(default_factory=list)
    version: int = 1
    provenance: dict[str, Any] = Field(
        default_factory=lambda: {"created_by": "seed_default", "source_trust": "TRUSTED_INTERNAL"}
    )
    updated_at: str = Field(default_factory=utc_now_iso)


class LessonRecord(StrictModel):
    id: str = Field(default_factory=lambda: new_id("lsn"))
    created_at: str = Field(default_factory=utc_now_iso)
    domain: Domain | None = None
    rule_id: str | None = None
    summary: str
    provenance: ProvenanceTag = ProvenanceTag.TRUSTED_INTERNAL
    source_scan_id: str = ""
    confidence: float = Field(default=0.70, ge=0.0, le=1.0)


class QuarantineItem(StrictModel):
    id: str = Field(default_factory=lambda: new_id("qnt"))
    created_at: str = Field(default_factory=utc_now_iso)
    scan_id: str = ""
    item_type: Literal["rule", "lesson", "prompt_diff"] = "lesson"
    source_trust: ProvenanceTag = ProvenanceTag.UNTRUSTED_EXTERNAL
    reason: str
    payload: dict[str, Any] = Field(default_factory=dict)
    status: Literal["pending", "approved", "rejected"] = "pending"
    decided_at: str | None = None
    decision_note: str | None = None


class ApprovalRequest(StrictModel):
    """Raw machine-derived HITL approval request (never LLM persuasion copy)."""

    request_id: str = Field(default_factory=lambda: new_id("apr"))
    created_at: str = Field(default_factory=utc_now_iso)
    scan_id: str = ""
    agent: str = "egress_gateway"
    target_host: str
    http_method: str = "GET"
    path_prefix: str = "/"
    risk_tier: RiskTier = RiskTier.TIER_1_INTEL
    ttl_sec: int = 300
    max_requests: int = 5
    max_bytes: int = 262144
    reason_code: str = "external_egress_requires_hitl"
    status: Literal["pending", "approved", "denied", "expired"] = "pending"
    decided_at: str | None = None


class AgentEvent(StrictModel):
    id: str = Field(default_factory=lambda: new_id("evt"))
    scan_id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    event_type: str
    agent: str
    stage: str = ""
    step: int = 0
    message: str = ""
    data: dict[str, Any] = Field(default_factory=dict)


class ScanRequest(StrictModel):
    target: str = Field(default="127.0.0.1", min_length=1, max_length=256)
    mode: Literal["local", "offline", "passive", "full"] = "local"
    domains: list[Domain] = Field(
        default_factory=lambda: [Domain.OS, Domain.NETWORK, Domain.APP, Domain.WEBAPP]
    )
    target_path: str | None = None
    config_text: str | None = None
    log_text: str | None = None
    headers_text: str | None = None
    allow_intel: bool = False
    llm_model: str | None = None
    max_steps: int | None = Field(default=None, ge=1, le=50)


class ScanSummary(StrictModel):
    run_id: str
    target: str
    mode: str
    status: RunStatus
    domains: list[str] = Field(default_factory=list)
    risk_score: float = 0.0
    findings_count: int = 0
    confirmed_count: int = 0
    false_positive_count: int = 0
    step_count: int = 0
    max_steps: int = 12
    created_at: str = Field(default_factory=utc_now_iso)
    completed_at: str | None = None
    provider: str = "offline"
    duration_ms: int = 0


class FeedbackRequest(StrictModel):
    verdict: Literal["confirmed", "false_positive", "accepted_risk"]
    note: str = Field(default="", max_length=500)


class RulePatchRequest(StrictModel):
    enabled: bool | None = None
    confidence: float | None = Field(default=None, ge=0.30, le=0.98)
    note: str = Field(default="", max_length=500)
    human_approved: bool = False


class QuarantineDecisionRequest(StrictModel):
    decision: Literal["approve", "reject"]
    note: str = Field(default="", max_length=500)


class ApprovalDecisionRequest(StrictModel):
    decision: Literal["approve", "deny"]


class ModelConfigRequest(StrictModel):
    provider: Literal["offline", "ollama", "openai_compat"]
    model: str = Field(default="", max_length=128)
    base_url: str | None = Field(default=None, max_length=256)
    timeout_sec: int | None = Field(default=None, ge=5, le=300)
