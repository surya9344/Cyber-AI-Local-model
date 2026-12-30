"""Fail-closed ScopeGuard enforcing target authorization, Risk Tiers 0-4, and HITL approvals."""

from __future__ import annotations

import ipaddress
import json
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.schemas import ApprovalRequest, RiskTier, utc_now_iso
from app.security.audit_log import AuditLog

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}
_TIER4_KEYWORDS = {
    "exploit_delivery",
    "exploit",
    "brute_force",
    "bruteforce",
    "dos_flood",
    "ddos",
    "credential_harvesting",
    "lateral_movement",
    "arbitrary_external_post",
    "reverse_shell",
    "malware",
}


@dataclass
class ScopeDecision:
    allowed: bool
    risk_tier: RiskTier
    reason: str
    requires_hitl: bool = False
    error: str | None = None
    normalized_host: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


def _normalize_target_host(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        return (parsed.hostname or "").lower().strip()
    # Handle IPv6 bracket notation or host:port
    if raw.startswith("[") and "]" in raw:
        return raw[1 : raw.index("]")].lower()
    if raw.count(":") == 1 and not raw.startswith("::"):
        return raw.split(":", 1)[0].lower()
    return raw.lower()


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        addr = ipaddress.ip_address(host)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        return addr
    except ValueError:
        return None


class ScopeGuard:
    """Fail-closed policy gate for scan targets and Risk Tier classification."""

    def __init__(self, scope_path: str | Path, audit_log: AuditLog | None = None) -> None:
        self.scope_path = Path(scope_path)
        self.audit_log = audit_log
        self._lock = threading.RLock()
        self._policy: dict[str, Any] | None = None
        self._load_error: str | None = None
        self._pending_approvals: dict[str, ApprovalRequest] = {}
        self.reload()

    def reload(self) -> tuple[bool, str | None]:
        """Reload scope.json fail-closed: malformed JSON denies external actions."""
        with self._lock:
            if not self.scope_path.exists():
                self._policy = None
                self._load_error = f"scope_file_missing: {self.scope_path}"
                self._audit("scope_reload_failed", {"error": self._load_error}, severity="ERROR")
                return False, self._load_error
            try:
                raw = self.scope_path.read_text(encoding="utf-8")
                data = json.loads(raw)
                if not isinstance(data, dict):
                    raise ValueError("scope.json root must be a JSON object")
                if not isinstance(data.get("allowed_hosts", []), list):
                    raise ValueError("allowed_hosts must be a list")
                if not isinstance(data.get("allowed_cidrs", []), list):
                    raise ValueError("allowed_cidrs must be a list")
                self._policy = data
                self._load_error = None
                return True, None
            except Exception as exc:
                self._policy = None
                self._load_error = f"scope_file_malformed: {exc}"
                self._audit("scope_reload_failed", {"error": self._load_error}, severity="CRITICAL")
                return False, self._load_error

    @property
    def is_valid(self) -> bool:
        with self._lock:
            return self._policy is not None and self._load_error is None

    @property
    def load_error(self) -> str | None:
        with self._lock:
            return self._load_error

    def get_policy(self) -> dict[str, Any]:
        with self._lock:
            if self._policy is None:
                return {"error": self._load_error or "scope_unavailable", "mode": "fail_closed"}
            return dict(self._policy)

    def update_policy(self, policy: dict[str, Any]) -> tuple[bool, str | None]:
        """Validate and persist updated scope policy."""
        if not isinstance(policy, dict):
            return False, "policy must be a JSON object"
        if not isinstance(policy.get("allowed_hosts", []), list):
            return False, "allowed_hosts must be a list"
        if not isinstance(policy.get("allowed_cidrs", []), list):
            return False, "allowed_cidrs must be a list"
        try:
            self.scope_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.scope_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
            tmp.replace(self.scope_path)
        except OSError as exc:
            return False, f"write_failed: {exc}"
        ok, err = self.reload()
        self._audit("scope_policy_updated", {"ok": ok, "mode": policy.get("mode")})
        return ok, err

    def classify_action(
        self,
        target: str,
        *,
        action: str = "passive_scan",
        mode: str = "local",
    ) -> ScopeDecision:
        """Classify risk tier and evaluate fail-closed authorization for a target/action."""
        action_lower = (action or "").strip().lower()
        if action_lower in _TIER4_KEYWORDS or any(kw in action_lower for kw in _TIER4_KEYWORDS):
            self._audit(
                "scope_tier4_blocked",
                {"target": target, "action": action_lower},
                severity="CRITICAL",
            )
            return ScopeDecision(
                allowed=False,
                risk_tier=RiskTier.TIER_4_BLOCKED,
                reason="tier_4_prohibited_action",
                normalized_host=_normalize_target_host(target),
            )

        host = _normalize_target_host(target)
        if not host:
            return ScopeDecision(
                allowed=False,
                risk_tier=RiskTier.TIER_4_BLOCKED,
                reason="empty_target",
            )

        with self._lock:
            policy = self._policy
            load_error = self._load_error

        if policy is None:
            self._audit(
                "scope_fail_closed",
                {"target": host, "error": load_error},
                severity="ERROR",
            )
            return ScopeDecision(
                allowed=False,
                risk_tier=RiskTier.TIER_4_BLOCKED,
                reason="scope_policy_invalid_fail_closed",
                error=load_error,
                normalized_host=host,
            )

        # Tier 0 loopback/local
        if self._is_loopback(host):
            tier = RiskTier.TIER_0_OFFLINE if mode in {"local", "offline"} else RiskTier.TIER_2_PASSIVE
            return ScopeDecision(
                allowed=True,
                risk_tier=tier,
                reason="authorized_loopback",
                requires_hitl=False,
                normalized_host=host,
            )

        # Check explicit allowlist (hosts / CIDRs)
        allowed_hosts = {str(h).lower().strip() for h in policy.get("allowed_hosts", [])}
        is_allowlisted = host in allowed_hosts
        if not is_allowlisted:
            ip_obj = _parse_ip(host)
            if ip_obj is not None:
                for cidr in policy.get("allowed_cidrs", []):
                    try:
                        net = ipaddress.ip_network(str(cidr), strict=False)
                        if ip_obj in net:
                            is_allowlisted = True
                            break
                    except ValueError:
                        continue

        if not is_allowlisted:
            self._audit(
                "scope_target_denied",
                {"target": host, "action": action_lower, "mode": mode},
                severity="WARNING",
            )
            return ScopeDecision(
                allowed=False,
                risk_tier=RiskTier.TIER_3_ACTIVE if action_lower.startswith("active") else RiskTier.TIER_2_PASSIVE,
                reason="target_not_in_scope",
                requires_hitl=True,
                normalized_host=host,
            )

        if action_lower.startswith("active"):
            if not policy.get("allow_tier3_active", False):
                return ScopeDecision(
                    allowed=False,
                    risk_tier=RiskTier.TIER_3_ACTIVE,
                    reason="tier_3_active_disabled_by_policy",
                    requires_hitl=True,
                    normalized_host=host,
                )
            return ScopeDecision(
                allowed=True,
                risk_tier=RiskTier.TIER_3_ACTIVE,
                reason="authorized_tier3_requires_hitl",
                requires_hitl=True,
                normalized_host=host,
            )

        requires_hitl = bool(policy.get("external_targets_require_hitl", True))
        return ScopeDecision(
            allowed=True,
            risk_tier=RiskTier.TIER_2_PASSIVE,
            reason="authorized_in_scope",
            requires_hitl=requires_hitl,
            normalized_host=host,
        )

    def create_approval_request(
        self,
        *,
        target_host: str,
        http_method: str = "GET",
        path_prefix: str = "/",
        risk_tier: RiskTier = RiskTier.TIER_1_INTEL,
        scan_id: str = "",
        agent: str = "egress_gateway",
        ttl_sec: int = 300,
        max_requests: int = 5,
        max_bytes: int = 262144,
        reason_code: str = "external_egress_requires_hitl",
    ) -> ApprovalRequest:
        """Create a raw machine-derived HITL approval request (never LLM prose)."""
        if risk_tier == RiskTier.TIER_4_BLOCKED:
            raise PermissionError("Cannot create approval request for TIER_4_BLOCKED action")
        req = ApprovalRequest(
            scan_id=scan_id,
            agent=agent,
            target_host=_normalize_target_host(target_host),
            http_method=http_method.upper(),
            path_prefix=path_prefix,
            risk_tier=risk_tier,
            ttl_sec=max(30, min(ttl_sec, 3600)),
            max_requests=max(1, min(max_requests, 50)),
            max_bytes=max(1024, min(max_bytes, 2_097_152)),
            reason_code=reason_code,
        )
        with self._lock:
            self._pending_approvals[req.request_id] = req
        self._audit(
            "hitl_approval_requested",
            {
                "request_id": req.request_id,
                "target_host": req.target_host,
                "http_method": req.http_method,
                "risk_tier": str(req.risk_tier),
                "ttl_sec": req.ttl_sec,
            },
        )
        return req

    def list_pending_approvals(self) -> list[ApprovalRequest]:
        with self._lock:
            return [r for r in self._pending_approvals.values() if r.status == "pending"]

    def decide_approval(self, request_id: str, decision: str) -> ApprovalRequest | None:
        normalized = decision.strip().lower()
        if normalized not in {"approve", "deny"}:
            raise ValueError("decision must be 'approve' or 'deny'")
        with self._lock:
            req = self._pending_approvals.get(request_id)
            if req is None:
                return None
            req.status = "approved" if normalized == "approve" else "denied"
            req.decided_at = utc_now_iso()
        self._audit(
            f"hitl_approval_{req.status}",
            {"request_id": request_id, "target_host": req.target_host},
        )
        return req

    @staticmethod
    def _is_loopback(host: str) -> bool:
        if host in _LOOPBACK_HOSTS:
            return True
        ip_obj = _parse_ip(host)
        return bool(ip_obj and ip_obj.is_loopback)

    def _audit(self, event: str, payload: dict[str, Any], severity: str = "INFO") -> None:
        if self.audit_log is not None:
            self.audit_log.append(event, payload, actor="scope_guard", severity=severity)
