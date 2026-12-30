"""Bounded, weight-free self-learning engine with anti-poisoning quarantine and regression replay."""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from pathlib import Path
from typing import Any

from app.config import Settings
from app.db import Database
from app.schemas import (
    LessonRecord,
    MatchType,
    MistakeCode,
    MistakeRecord,
    ProvenanceTag,
    QuarantineItem,
    RuleDefinition,
    utc_now_iso,
)
from app.security.audit_log import AuditLog
from app.security.sanitizer import detect_injection, strip_imperatives

MAX_LESSONS = 20
CONFIDENCE_MIN = 0.30
CONFIDENCE_MAX = 0.98
HYSTERESIS_MIN_HITS = 3
MAX_CONFIDENCE_DELTA = 0.15

_VALID_MATCH_TYPES = {m.value for m in MatchType}
# Detect classic nested quantifier ReDoS patterns like (a+)+, (.*)*, (a{2,})+
_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*(?:[+*]|\{(?:\d+,?\d*|,\d*)\})[^)]*\)\s*[+*{]")
# Detect quantified alternation groups like (a|a?)+$, (ab|a)+
_QUANTIFIED_ALT_RE = re.compile(r"\([^)]*\|[^)]*\)\s*[+*{]")
# Detect numeric backreferences (\1 .. \9) and named backreferences ((?P=name))
_BACKREF_RE = re.compile(r"(?<!\\)(?:\\\\)*(?:\\[1-9]|\(\?P=)")
# Detect inline verbose mode flag (?x, (?ix, etc. which allows comments between ) and +
_VERBOSE_FLAG_RE = re.compile(r"\(\?[aiLmsux-]*x")
# Detect inline comments (?#...) which can hide quantifiers between ) and +
_INLINE_COMMENT_RE = re.compile(r"(?<!\\)(?:\\\\)*\(\?#")
# Detect conditional group syntax (?(id/name)yes|no)
_CONDITIONAL_GROUP_RE = re.compile(r"(?<!\\)(?:\\\\)*\(\?\(")
_BRACE_QUANTIFIER_RE = re.compile(r"\{(\d*)(?:,(\d*))?\}")


def _scan_group_redos(pattern: str) -> str | None:
    """Stack-based check catching nested quantifiers, quantified alternations, and unbounded quantifier chains."""
    # Each frame stores [has_quantifier, has_alternation]
    stack: list[list[bool]] = []
    in_char_class = False
    char_class_start = 0
    last_atom: tuple[int, str] | None = None
    unbounded_count = 0
    atom_unbounded_counts: dict[str, int] = {}
    prev_q_end = -1
    prev_q_atom: str | None = None
    i = 0
    n = len(pattern)

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            atom_end = min(i + 2, n)
            if not in_char_class:
                last_atom = (i, pattern[i:atom_end])
            i += 2
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
                last_atom = (char_class_start, pattern[char_class_start : i + 1])
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            char_class_start = i
            i += 1
            continue
        if ch == "(":
            stack.append([False, False])
            last_atom = None
            # Skip group extension introducers like (?:, (?=, (?!, (?i:
            if i + 1 < n and pattern[i + 1] == "?":
                i += 2
            else:
                i += 1
            continue
        if ch == ")":
            if stack:
                has_quant, has_alt = stack.pop()
                j = i + 1
                while j < n and pattern[j].isspace():
                    j += 1
                outer_quantified = j < n and pattern[j] in "+*{"
                if outer_quantified:
                    if has_quant:
                        return "regex_nested_quantifier_redos"
                    if has_alt:
                        return "regex_quantified_alternation_redos"
                if stack:
                    if has_quant or outer_quantified:
                        stack[-1][0] = True
                    if has_alt:
                        stack[-1][1] = True
            last_atom = (i, ")")
            i += 1
            continue
        if ch == "|":
            if stack:
                stack[-1][1] = True
            last_atom = None
            i += 1
            continue
        if ch in "+*":
            if stack:
                stack[-1][0] = True
            q_end = i + 1
            if q_end < n and pattern[q_end] == "?":
                q_end += 1
            unbounded_count += 1
            if unbounded_count > 3:
                return "regex_too_many_unbounded_quantifiers"
            if last_atom is not None:
                atom_start, atom_text = last_atom
                if prev_q_end == atom_start and prev_q_atom == atom_text:
                    return "regex_adjacent_unbounded_quantifiers"
                count = atom_unbounded_counts.get(atom_text, 0) + 1
                if count > 2:
                    return "regex_too_many_unbounded_quantifiers"
                atom_unbounded_counts[atom_text] = count
                prev_q_end = q_end
                prev_q_atom = atom_text
            last_atom = None
            i = q_end
            continue
        if ch == "?":
            if stack:
                stack[-1][0] = True
            last_atom = None
            i += 1
            continue
        if ch == "{":
            m = _BRACE_QUANTIFIER_RE.match(pattern, i)
            if m and (m.group(1) or m.group(2) or "," in m.group(0)):
                if stack:
                    stack[-1][0] = True
                min_s = m.group(1) or "0"
                max_s = m.group(2)
                is_variable = max_s is not None and (max_s == "" or int(min_s) != int(max_s))
                if is_variable:
                    q_end = m.end()
                    if q_end < n and pattern[q_end] == "?":
                        q_end += 1
                    unbounded_count += 1
                    if unbounded_count > 3:
                        return "regex_too_many_unbounded_quantifiers"
                    if last_atom is not None:
                        atom_start, atom_text = last_atom
                        if prev_q_end == atom_start and prev_q_atom == atom_text:
                            return "regex_adjacent_unbounded_quantifiers"
                        count = atom_unbounded_counts.get(atom_text, 0) + 1
                        if count > 2:
                            return "regex_too_many_unbounded_quantifiers"
                        atom_unbounded_counts[atom_text] = count
                        prev_q_end = q_end
                        prev_q_atom = atom_text
                    last_atom = None
                    i = q_end
                    continue
                last_atom = None
                i = m.end()
                continue
        last_atom = (i, ch)
        i += 1
    return None


def validate_regex_bounded(pattern: str) -> tuple[bool, str | None]:
    """Validate that a regex pattern is bounded (<=80 chars) and free of ReDoS constructs."""
    if not isinstance(pattern, str) or not pattern:
        return False, "regex_empty"
    if len(pattern) > 80:
        return False, "regex_too_long_max_80"
    if _BACKREF_RE.search(pattern):
        return False, "regex_backreference_disallowed"
    if _VERBOSE_FLAG_RE.search(pattern):
        return False, "regex_verbose_mode_disallowed"
    if _INLINE_COMMENT_RE.search(pattern):
        return False, "regex_comment_disallowed"
    if _CONDITIONAL_GROUP_RE.search(pattern):
        return False, "regex_conditional_group_disallowed"
    if _NESTED_QUANTIFIER_RE.search(pattern):
        return False, "regex_nested_quantifier_redos"
    if _QUANTIFIED_ALT_RE.search(pattern):
        return False, "regex_quantified_alternation_redos"
    scan_err = _scan_group_redos(pattern)
    if scan_err:
        return False, scan_err
    try:
        re.compile(pattern)
    except re.error as exc:
        return False, f"regex_invalid: {exc}"
    return True, None


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    text = json.dumps(data, indent=2, sort_keys=False) + "\n"
    with tmp_path.open("w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, path)


def verify_prompt_manifest(prompts_dir: str | Path) -> dict[str, Any]:
    """Verify SHA-256 hashes of all versioned prompts listed in prompts/manifest.json."""
    base = Path(prompts_dir)
    manifest_path = base / "manifest.json"
    if not manifest_path.exists():
        return {"valid": False, "error": "manifest_missing", "checked": 0, "mismatches": []}
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"valid": False, "error": f"manifest_invalid_json: {exc}", "checked": 0, "mismatches": []}

    prompts = manifest.get("prompts", {})
    if not isinstance(prompts, dict) or not prompts:
        return {"valid": False, "error": "manifest_empty", "checked": 0, "mismatches": []}

    mismatches: list[dict[str, str]] = []
    checked = 0
    for role, meta in prompts.items():
        rel = meta.get("path", "")
        expected = meta.get("sha256", "")
        fpath = base / rel
        if not fpath.exists():
            mismatches.append({"role": role, "reason": "file_missing", "path": rel})
            continue
        actual = hashlib.sha256(fpath.read_bytes()).hexdigest()
        checked += 1
        if actual != expected:
            mismatches.append(
                {"role": role, "reason": "sha256_mismatch", "expected": expected, "actual": actual}
            )
    return {
        "valid": len(mismatches) == 0,
        "version": manifest.get("version", "unknown"),
        "checked": checked,
        "mismatches": mismatches,
    }


def _default_rules() -> list[dict[str, Any]]:
    return [
        {
            "rule_id": "LOCAL_WILDCARD_BIND",
            "title": "Service Bound to Wildcard Interface",
            "domain": "network",
            "category": "local_network",
            "match_type": "listening_port_wildcard",
            "pattern": {"addresses": ["0.0.0.0", "::"], "ignore_ports": []},
            "severity": "MEDIUM",
            "confidence": 0.80,
            "enabled": True,
            "description": "Listening socket bound to all interfaces increases unintended network exposure.",
            "remediation": "Bind local-only services to 127.0.0.1 or ::1 unless LAN/WAN exposure is required.",
            "framework_refs": ["CIS-Control-9", "OWASP-LLM06"],
            "version": 1,
            "provenance": {"created_by": "seed_default", "source_trust": "TRUSTED_INTERNAL"},
        },
        {
            "rule_id": "LOCAL_RISKY_PORT",
            "title": "Risky or Legacy Service Port Exposed",
            "domain": "network",
            "category": "local_network",
            "match_type": "risky_port",
            "pattern": {"ports": [21, 23, 445, 3389, 5900, 6379, 27017]},
            "severity": "HIGH",
            "confidence": 0.85,
            "enabled": True,
            "description": "Legacy cleartext or sensitive data-store port detected listening.",
            "remediation": "Disable unnecessary services, enforce firewall rules, and require encrypted authenticated access.",
            "framework_refs": ["CIS-Control-4", "NIST-SC-7"],
            "version": 1,
            "provenance": {"created_by": "seed_default", "source_trust": "TRUSTED_INTERNAL"},
        },
        {
            "rule_id": "HTTP_MISSING_HSTS",
            "title": "Missing Strict-Transport-Security Header",
            "domain": "webapp",
            "category": "web_headers",
            "match_type": "missing_header",
            "pattern": {"header": "strict-transport-security"},
            "severity": "MEDIUM",
            "confidence": 0.82,
            "enabled": True,
            "description": "HTTPS responses without HSTS allow potential downgrade attacks.",
            "remediation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains'.",
            "framework_refs": ["OWASP-A05:2021"],
            "version": 1,
            "provenance": {"created_by": "seed_default", "source_trust": "TRUSTED_INTERNAL"},
        },
        {
            "rule_id": "HTTP_MISSING_CSP",
            "title": "Missing Content-Security-Policy Header",
            "domain": "webapp",
            "category": "web_headers",
            "match_type": "missing_header",
            "pattern": {"header": "content-security-policy"},
            "severity": "MEDIUM",
            "confidence": 0.78,
            "enabled": True,
            "description": "Missing CSP reduces defense-in-depth against XSS and untrusted resource loading.",
            "remediation": "Define a strict Content-Security-Policy restricting script-src and default-src.",
            "framework_refs": ["OWASP-A03:2021", "OWASP-A05:2021"],
            "version": 1,
            "provenance": {"created_by": "seed_default", "source_trust": "TRUSTED_INTERNAL"},
        },
        {
            "rule_id": "HTTP_MISSING_XFO",
            "title": "Missing X-Frame-Options Header",
            "domain": "webapp",
            "category": "web_headers",
            "match_type": "missing_header",
            "pattern": {"header": "x-frame-options"},
            "severity": "LOW",
            "confidence": 0.76,
            "enabled": True,
            "description": "Missing X-Frame-Options (or frame-ancestors CSP) exposes pages to clickjacking.",
            "remediation": "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN'.",
            "framework_refs": ["OWASP-A05:2021"],
            "version": 1,
            "provenance": {"created_by": "seed_default", "source_trust": "TRUSTED_INTERNAL"},
        },
        {
            "rule_id": "HTTP_MISSING_XCTO",
            "title": "Missing X-Content-Type-Options Header",
            "domain": "webapp",
            "category": "web_headers",
            "match_type": "missing_header",
            "pattern": {"header": "x-content-type-options"},
            "severity": "LOW",
            "confidence": 0.80,
            "enabled": True,
            "description": "Missing X-Content-Type-Options allows MIME-type sniffing in legacy browsers.",
            "remediation": "Set 'X-Content-Type-Options: nosniff'.",
            "framework_refs": ["OWASP-A05:2021"],
            "version": 1,
            "provenance": {"created_by": "seed_default", "source_trust": "TRUSTED_INTERNAL"},
        },
        {
            "rule_id": "TLS_EXPIRING_SOON",
            "title": "TLS Certificate Expiring Soon",
            "domain": "webapp",
            "category": "tls",
            "match_type": "tls_days_remaining_lt",
            "pattern": {"days": 30},
            "severity": "HIGH",
            "confidence": 0.90,
            "enabled": True,
            "description": "TLS certificate expires within 30 days, risking service outage or trust errors.",
            "remediation": "Renew the TLS certificate and verify automated renewal monitoring.",
            "framework_refs": ["OWASP-A02:2021"],
            "version": 1,
            "provenance": {"created_by": "seed_default", "source_trust": "TRUSTED_INTERNAL"},
        },
        {
            "rule_id": "HTTP_WEAK_CORS",
            "title": "Overly Permissive Wildcard CORS Header",
            "domain": "webapp",
            "category": "web_headers",
            "match_type": "header_value_regex_bounded",
            "pattern": {"header": "access-control-allow-origin", "regex": r"^\*$"},
            "severity": "MEDIUM",
            "confidence": 0.74,
            "enabled": True,
            "description": "Wildcard Access-Control-Allow-Origin allows any origin to read responses.",
            "remediation": "Restrict CORS origins to an explicit allowlist of trusted origins.",
            "framework_refs": ["OWASP-A05:2021"],
            "version": 1,
            "provenance": {"created_by": "seed_default", "source_trust": "TRUSTED_INTERNAL"},
        },
        {
            "rule_id": "HTTP_INSECURE_COOKIE",
            "title": "Session Cookie Missing Secure Flag",
            "domain": "webapp",
            "category": "web_headers",
            "match_type": "header_value_regex_bounded",
            "pattern": {"header": "set-cookie", "regex": r"^(?!.*(?i:;\s*secure)).+$"},
            "severity": "MEDIUM",
            "confidence": 0.72,
            "enabled": True,
            "description": "Cookie set without the Secure attribute may be transmitted over cleartext HTTP.",
            "remediation": "Add 'Secure; HttpOnly; SameSite=Lax' attributes to session cookies.",
            "framework_refs": ["OWASP-A02:2021", "OWASP-A07:2021"],
            "version": 1,
            "provenance": {"created_by": "seed_default", "source_trust": "TRUSTED_INTERNAL"},
        },
    ]


def _default_regression_cases() -> list[dict[str, Any]]:
    return [
        {
            "case_id": "reg_wildcard_bind_positive_negative",
            "description": "Wildcard 0.0.0.0 bind triggers LOCAL_WILDCARD_BIND; loopback does not.",
            "rule_id": "LOCAL_WILDCARD_BIND",
            "positive_input": {"listening_ports": [{"addr": "0.0.0.0", "port": 8080}]},
            "negative_input": {"listening_ports": [{"addr": "127.0.0.1", "port": 8080}]},
            "expected_match_positive": True,
            "expected_match_negative": False,
        },
        {
            "case_id": "reg_risky_port_positive_negative",
            "description": "Port 23 (Telnet) triggers LOCAL_RISKY_PORT; port 8443 does not.",
            "rule_id": "LOCAL_RISKY_PORT",
            "positive_input": {"listening_ports": [{"addr": "127.0.0.1", "port": 23}]},
            "negative_input": {"listening_ports": [{"addr": "127.0.0.1", "port": 8443}]},
            "expected_match_positive": True,
            "expected_match_negative": False,
        },
        {
            "case_id": "reg_missing_hsts_positive_negative",
            "description": "Non-empty headers without HSTS trigger HTTP_MISSING_HSTS; empty headers skip.",
            "rule_id": "HTTP_MISSING_HSTS",
            "positive_input": {"http_headers": {"content-type": "text/html"}},
            "negative_input": {
                "http_headers": {
                    "content-type": "text/html",
                    "strict-transport-security": "max-age=31536000",
                }
            },
            "expected_match_positive": True,
            "expected_match_negative": False,
        },
        {
            "case_id": "reg_tls_expiry_positive_negative",
            "description": "TLS cert with 10 days remaining triggers TLS_EXPIRING_SOON; 120 days does not.",
            "rule_id": "TLS_EXPIRING_SOON",
            "positive_input": {"tls_days_remaining": 10},
            "negative_input": {"tls_days_remaining": 120},
            "expected_match_positive": True,
            "expected_match_negative": False,
        },
    ]


def evaluate_rule_on_fixture(rule: dict[str, Any], fixture_input: dict[str, Any]) -> bool:
    """Evaluate a single declarative rule against a synthetic regression fixture input."""
    if not rule.get("enabled", True):
        return False
    mtype = rule.get("match_type")
    pattern = rule.get("pattern") or {}

    if mtype == MatchType.LISTENING_PORT_WILDCARD.value:
        addrs = set(pattern.get("addresses", ["0.0.0.0", "::"]))
        ignore = set(pattern.get("ignore_ports", []))
        for sock in fixture_input.get("listening_ports", []):
            if sock.get("addr") in addrs and sock.get("port") not in ignore:
                return True
        return False

    if mtype == MatchType.RISKY_PORT.value:
        risky = set(pattern.get("ports", []))
        for sock in fixture_input.get("listening_ports", []):
            if sock.get("port") in risky:
                return True
        return False

    if mtype == MatchType.MISSING_HEADER.value:
        headers = {str(k).lower(): str(v) for k, v in (fixture_input.get("http_headers") or {}).items()}
        if not headers:
            # Empty header guard: never emit false missing-header findings
            return False
        target_header = str(pattern.get("header", "")).lower()
        return bool(target_header) and target_header not in headers

    if mtype == MatchType.TLS_DAYS_REMAINING_LT.value:
        days = fixture_input.get("tls_days_remaining")
        if days is None:
            return False
        threshold = int(pattern.get("days", 30))
        return int(days) < threshold

    if mtype == MatchType.HEADER_VALUE_REGEX_BOUNDED.value:
        headers = {str(k).lower(): str(v) for k, v in (fixture_input.get("http_headers") or {}).items()}
        target_header = str(pattern.get("header", "")).lower()
        regex = str(pattern.get("regex", ""))
        if not headers or target_header not in headers:
            return False
        ok, _ = validate_regex_bounded(regex)
        if not ok:
            return False
        return bool(re.search(regex, headers[target_header]))

    return False


class LearningEngine:
    """Manages declarative rules, bounded lessons, mistakes, quarantine, and regression replay."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        audit_log: AuditLog | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.audit_log = audit_log
        self._lock = threading.RLock()
        self.ensure_defaults()

    def ensure_defaults(self) -> None:
        """Seed default rules, lessons file, and synthetic regression fixtures if missing."""
        self.settings.ensure_data_dirs()
        with self._lock:
            if not self.settings.RULES_PATH.exists():
                _atomic_write_json(
                    self.settings.RULES_PATH,
                    {"version": 1, "updated_at": utc_now_iso(), "rules": _default_rules()},
                )
            if not self.settings.LESSONS_PATH.exists():
                _atomic_write_json(
                    self.settings.LESSONS_PATH,
                    {"version": 1, "max_lessons": MAX_LESSONS, "lessons": []},
                )
            for case in _default_regression_cases():
                case_path = self.settings.REGRESSION_DIR / f"{case['case_id']}.json"
                if not case_path.exists():
                    _atomic_write_json(case_path, case)

    # --- Rules ---

    def _load_rules_doc(self) -> dict[str, Any]:
        if not self.settings.RULES_PATH.exists():
            self.ensure_defaults()
        doc = json.loads(self.settings.RULES_PATH.read_text(encoding="utf-8"))
        rules = doc.get("rules", [])
        # Backward compatibility backfill: version=1 and provenance
        for rule in rules:
            if "version" not in rule or not rule["version"]:
                rule["version"] = 1
            if "provenance" not in rule or not isinstance(rule["provenance"], dict):
                rule["provenance"] = {"created_by": "seed_default", "source_trust": "TRUSTED_INTERNAL"}
            if "enabled" not in rule:
                rule["enabled"] = True
        doc["rules"] = rules
        return doc

    def list_rules(self) -> dict[str, Any]:
        with self._lock:
            doc = self._load_rules_doc()
            return {"version": doc.get("version", 1), "updated_at": doc.get("updated_at"), "rules": doc["rules"]}

    def get_active_rules(self) -> list[dict[str, Any]]:
        """Return only enabled declarative rules (fixes legacy prototype bug)."""
        with self._lock:
            doc = self._load_rules_doc()
            return [r for r in doc["rules"] if r.get("enabled", True) is True]

    def validate_rule(self, rule: dict[str, Any]) -> tuple[bool, str | None]:
        """Validate a declarative rule against the closed 5-enum match_type schema."""
        mtype = rule.get("match_type")
        if mtype not in _VALID_MATCH_TYPES:
            return False, f"invalid_match_type: {mtype!r}"
        if mtype == MatchType.HEADER_VALUE_REGEX_BOUNDED.value:
            regex = str((rule.get("pattern") or {}).get("regex", ""))
            ok, err = validate_regex_bounded(regex)
            if not ok:
                return False, err
        try:
            RuleDefinition.model_validate(rule)
        except Exception as exc:
            return False, f"schema_validation_failed: {exc}"
        return True, None

    def _backup_rule(self, rule: dict[str, Any]) -> None:
        rid = rule["rule_id"]
        hist_path = self.settings.RULE_HISTORY_DIR / f"{rid}.json"
        history: list[dict[str, Any]] = []
        if hist_path.exists():
            try:
                history = json.loads(hist_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                history = []
        history.append(dict(rule))
        # Keep last 10 snapshots
        _atomic_write_json(hist_path, history[-10:])

    def add_rule(
        self,
        rule: dict[str, Any],
        *,
        provenance: ProvenanceTag = ProvenanceTag.TRUSTED_INTERNAL,
        scan_id: str = "",
    ) -> dict[str, Any]:
        """Validate and add a new declarative rule (or quarantine if untrusted)."""
        ok, err = self.validate_rule(rule)
        if not ok:
            raise ValueError(err or "invalid_rule")

        if provenance == ProvenanceTag.UNTRUSTED_EXTERNAL:
            return self.quarantine_proposal(
                item_type="rule",
                payload=rule,
                reason="untrusted_external_provenance",
                scan_id=scan_id,
            )

        with self._lock:
            doc = self._load_rules_doc()
            if any(r["rule_id"] == rule["rule_id"] for r in doc["rules"]):
                raise ValueError(f"rule_already_exists: {rule['rule_id']}")
            rule_copy = RuleDefinition.model_validate(rule).model_dump()
            rule_copy["updated_at"] = utc_now_iso()
            doc["rules"].append(rule_copy)
            doc["version"] = int(doc.get("version", 1)) + 1
            doc["updated_at"] = utc_now_iso()
            _atomic_write_json(self.settings.RULES_PATH, doc)
        self._audit("rule_added", {"rule_id": rule_copy["rule_id"], "match_type": rule_copy["match_type"]})
        return {"status": "added", "rule": rule_copy}

    def patch_rule(
        self,
        rule_id: str,
        *,
        enabled: bool | None = None,
        confidence: float | None = None,
        note: str = "",
        human_approved: bool = False,
    ) -> dict[str, Any]:
        """Update rule enabled/confidence atomically with monotonic safety floor."""
        with self._lock:
            doc = self._load_rules_doc()
            target = next((r for r in doc["rules"] if r["rule_id"] == rule_id), None)
            if target is None:
                raise KeyError(f"rule_not_found: {rule_id}")

            sev = str(target.get("severity", "MEDIUM")).upper()
            if enabled is False and sev in {"HIGH", "CRITICAL"} and not human_approved:
                self._audit(
                    "rule_disable_blocked",
                    {"rule_id": rule_id, "severity": sev, "reason": "human_approval_required"},
                    severity="WARNING",
                )
                raise PermissionError(
                    f"Cannot disable {sev} rule {rule_id} without explicit human_approved=True"
                )

            self._backup_rule(target)
            if enabled is not None:
                target["enabled"] = bool(enabled)
            if confidence is not None:
                clamped = max(CONFIDENCE_MIN, min(CONFIDENCE_MAX, float(confidence)))
                target["confidence"] = round(clamped, 4)
            target["version"] = int(target.get("version", 1)) + 1
            target["updated_at"] = utc_now_iso()
            if note:
                target.setdefault("provenance", {})["last_note"] = note[:200]
            doc["version"] = int(doc.get("version", 1)) + 1
            doc["updated_at"] = utc_now_iso()
            _atomic_write_json(self.settings.RULES_PATH, doc)
        self._audit(
            "rule_patched",
            {"rule_id": rule_id, "enabled": target["enabled"], "confidence": target["confidence"], "human_approved": human_approved},
        )
        return target

    def rollback_rule(self, rule_id: str) -> dict[str, Any]:
        """Restore the most recent backed-up version of a rule atomically."""
        with self._lock:
            hist_path = self.settings.RULE_HISTORY_DIR / f"{rule_id}.json"
            if not hist_path.exists():
                raise KeyError(f"no_history_for_rule: {rule_id}")
            history = json.loads(hist_path.read_text(encoding="utf-8"))
            if not history:
                raise KeyError(f"empty_history_for_rule: {rule_id}")
            previous = history.pop()
            doc = self._load_rules_doc()
            idx = next((i for i, r in enumerate(doc["rules"]) if r["rule_id"] == rule_id), None)
            if idx is None:
                raise KeyError(f"rule_not_found: {rule_id}")
            previous["updated_at"] = utc_now_iso()
            doc["rules"][idx] = previous
            doc["version"] = int(doc.get("version", 1)) + 1
            doc["updated_at"] = utc_now_iso()
            _atomic_write_json(self.settings.RULES_PATH, doc)
            _atomic_write_json(hist_path, history)
        self._audit("rule_rolled_back", {"rule_id": rule_id, "restored_version": previous.get("version", 1)})
        return previous

    # --- Confidence Hysteresis ---

    def tune_rule_confidence(self, rule_id: str) -> dict[str, Any]:
        """Auto-tune rule confidence only when hits >= 3, delta capped to +/-0.15, bounded [0.30, 0.98]."""
        stats = self.db.get_rule_stats(rule_id)
        if not isinstance(stats, dict) or not stats:
            return {"tuned": False, "reason": "no_stats"}
        hits = int(stats.get("hits", 0))
        if hits < HYSTERESIS_MIN_HITS:
            return {"tuned": False, "reason": f"insufficient_hits:{hits}<{HYSTERESIS_MIN_HITS}"}

        confirmed = int(stats.get("confirmed", 0))
        fps = int(stats.get("false_positives", 0))
        total_judged = confirmed + fps
        if total_judged < HYSTERESIS_MIN_HITS:
            return {"tuned": False, "reason": f"insufficient_judged:{total_judged}<{HYSTERESIS_MIN_HITS}"}

        with self._lock:
            doc = self._load_rules_doc()
            target = next((r for r in doc["rules"] if r["rule_id"] == rule_id), None)
            if target is None:
                return {"tuned": False, "reason": "rule_not_found"}
            current = float(target.get("confidence", 0.75))

        fp_rate = fps / total_judged
        delta = 0.0
        if fp_rate > 0.60:
            delta = -min(0.12, MAX_CONFIDENCE_DELTA)
        elif fp_rate > 0.30:
            delta = -0.05
        elif fp_rate == 0.0 and confirmed >= HYSTERESIS_MIN_HITS:
            delta = 0.03

        if delta == 0.0:
            return {"tuned": False, "reason": "within_hysteresis_band", "fp_rate": round(fp_rate, 3)}

        new_conf = round(max(CONFIDENCE_MIN, min(CONFIDENCE_MAX, current + delta)), 4)
        if new_conf == current:
            return {"tuned": False, "reason": "at_bound", "confidence": current}

        self.patch_rule(rule_id, confidence=new_conf, note=f"auto_tune fp_rate={fp_rate:.2f} hits={hits}")
        self.db.update_rule_stats(rule_id, confidence=new_conf, tuned=True)
        return {"tuned": True, "old_confidence": current, "new_confidence": new_conf, "delta": round(new_conf - current, 4)}

    # --- Mistakes ---

    def log_mistake(
        self,
        code: MistakeCode | str,
        summary: str,
        *,
        rule_id: str | None = None,
        scan_id: str = "",
        agent: str = "critic",
        severity: str = "MEDIUM",
        details: dict[str, Any] | None = None,
        provenance: ProvenanceTag = ProvenanceTag.TRUSTED_INTERNAL,
        quarantined: bool = False,
    ) -> dict[str, Any]:
        """Append a structured MistakeRecord to mistakes.jsonl."""
        norm_code = MistakeCode(code) if not isinstance(code, MistakeCode) else code
        rec = MistakeRecord(
            scan_id=scan_id,
            code=norm_code,
            rule_id=rule_id,
            agent=agent,
            severity=severity,  # type: ignore[arg-type]
            summary=summary[:500],
            details=details or {},
            provenance=provenance,
            quarantined=quarantined,
        ).model_dump()
        with self._lock:
            self.settings.MISTAKES_PATH.parent.mkdir(parents=True, exist_ok=True)
            with self.settings.MISTAKES_PATH.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
        return rec

    def list_mistakes(self, limit: int = 50) -> list[dict[str, Any]]:
        if not self.settings.MISTAKES_PATH.exists():
            return []
        items: list[dict[str, Any]] = []
        with self._lock:
            for line in self.settings.MISTAKES_PATH.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        items.reverse()
        return items[: max(1, min(limit, 500))]

    # --- Lessons & Anti-Poisoning Quarantine ---

    def list_lessons(self) -> list[dict[str, Any]]:
        with self._lock:
            if not self.settings.LESSONS_PATH.exists():
                return []
            doc = json.loads(self.settings.LESSONS_PATH.read_text(encoding="utf-8"))
            return list(doc.get("lessons", []))

    def add_lesson(
        self,
        summary: str,
        *,
        domain: str | None = None,
        rule_id: str | None = None,
        provenance: ProvenanceTag = ProvenanceTag.TRUSTED_INTERNAL,
        scan_id: str = "",
        confidence: float = 0.70,
    ) -> dict[str, Any]:
        """Add a bounded, sanitized lesson — OR quarantine if untrusted provenance."""
        suspected, indicators = detect_injection(summary)
        if provenance == ProvenanceTag.UNTRUSTED_EXTERNAL or suspected:
            reason = "untrusted_external_provenance" if provenance == ProvenanceTag.UNTRUSTED_EXTERNAL else f"injection_detected:{','.join(indicators)}"
            return self.quarantine_proposal(
                item_type="lesson",
                payload={"summary": summary[:400], "domain": domain, "rule_id": rule_id, "confidence": confidence},
                reason=reason,
                scan_id=scan_id,
            )

        cleaned = strip_imperatives(summary)
        if not cleaned:
            return {"status": "rejected", "reason": "empty_after_sanitization"}

        lesson = LessonRecord(
            domain=domain,  # type: ignore[arg-type]
            rule_id=rule_id,
            summary=cleaned,
            provenance=provenance,
            source_scan_id=scan_id,
            confidence=confidence,
        ).model_dump()

        with self._lock:
            doc = json.loads(self.settings.LESSONS_PATH.read_text(encoding="utf-8")) if self.settings.LESSONS_PATH.exists() else {"version": 1, "lessons": []}
            lessons: list[dict[str, Any]] = doc.get("lessons", [])
            # Avoid exact duplicates
            if any(lsn.get("summary") == cleaned for lsn in lessons):
                return {"status": "duplicate", "lesson": lesson}
            lessons.append(lesson)
            doc["lessons"] = lessons[-MAX_LESSONS:]
            doc["max_lessons"] = MAX_LESSONS
            doc["updated_at"] = utc_now_iso()
            _atomic_write_json(self.settings.LESSONS_PATH, doc)
        return {"status": "added", "lesson": lesson}

    def quarantine_proposal(
        self,
        *,
        item_type: str,
        payload: dict[str, Any],
        reason: str,
        scan_id: str = "",
    ) -> dict[str, Any]:
        item = QuarantineItem(
            scan_id=scan_id,
            item_type=item_type,  # type: ignore[arg-type]
            source_trust=ProvenanceTag.UNTRUSTED_EXTERNAL,
            reason=reason,
            payload=payload,
        ).model_dump()
        self.db.add_quarantine_item(item)
        self._audit("learning_quarantined", {"item_id": item["id"], "item_type": item_type, "reason": reason}, severity="WARNING")
        return {"status": "quarantined", "item": item}

    def decide_quarantine(self, item_id: str, decision: str, note: str = "") -> dict[str, Any]:
        norm = decision.strip().lower()
        if norm not in {"approve", "reject"}:
            raise ValueError("decision must be 'approve' or 'reject'")
        item = self.db.get_quarantine_item(item_id)
        if item is None:
            raise KeyError(f"quarantine_item_not_found: {item_id}")
        status = "approved" if norm == "approve" else "rejected"
        self.db.decide_quarantine(item_id, status, note)

        promoted: dict[str, Any] | None = None
        if status == "approved":
            payload = item.get("payload", {})
            if item["item_type"] == "lesson":
                promoted = self.add_lesson(
                    str(payload.get("summary", "")),
                    domain=payload.get("domain"),
                    rule_id=payload.get("rule_id"),
                    provenance=ProvenanceTag.TRUSTED_INTERNAL,
                    scan_id=item.get("scan_id", ""),
                    confidence=float(payload.get("confidence", 0.70)),
                )
            elif item["item_type"] == "rule":
                promoted = self.add_rule(
                    payload,
                    provenance=ProvenanceTag.TRUSTED_INTERNAL,
                    scan_id=item.get("scan_id", ""),
                )
        self._audit("quarantine_decided", {"item_id": item_id, "status": status})
        return {"id": item_id, "status": status, "promoted": promoted}

    # --- Regression Replay ---

    def run_regression_replay(self) -> dict[str, Any]:
        """Replay all synthetic fixtures in data/regression_cases/ against current rules."""
        with self._lock:
            doc = self._load_rules_doc()
            rules_by_id = {r["rule_id"]: r for r in doc["rules"]}

        case_files = sorted(self.settings.REGRESSION_DIR.glob("*.json"))
        passed = 0
        failures: list[dict[str, Any]] = []
        for cpath in case_files:
            try:
                case = json.loads(cpath.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                failures.append({"case_id": cpath.stem, "error": f"invalid_json: {exc}"})
                continue
            rid = case.get("rule_id", "")
            rule = rules_by_id.get(rid)
            if rule is None:
                failures.append({"case_id": case.get("case_id", cpath.stem), "rule_id": rid, "error": "rule_missing"})
                continue
            pos_actual = evaluate_rule_on_fixture(rule, case.get("positive_input", {}))
            neg_actual = evaluate_rule_on_fixture(rule, case.get("negative_input", {}))
            pos_expected = bool(case.get("expected_match_positive", True))
            neg_expected = bool(case.get("expected_match_negative", False))
            if pos_actual == pos_expected and neg_actual == neg_expected:
                passed += 1
            else:
                failures.append(
                    {
                        "case_id": case.get("case_id", cpath.stem),
                        "rule_id": rid,
                        "pos_expected": pos_expected,
                        "pos_actual": pos_actual,
                        "neg_expected": neg_expected,
                        "neg_actual": neg_actual,
                    }
                )
        return {"passed": passed, "total": len(case_files), "failures": failures}

    def get_summary(self) -> dict[str, Any]:
        db_summary = self.db.count_summary()
        mistakes = self.list_mistakes(limit=500)
        breakdown: dict[str, int] = {}
        for m in mistakes:
            code = str(m.get("code", "UNKNOWN"))
            breakdown[code] = breakdown.get(code, 0) + 1
        regression_count = len(list(self.settings.REGRESSION_DIR.glob("*.json")))
        return {
            **db_summary,
            "total_mistakes": len(mistakes),
            "total_lessons": len(self.list_lessons()),
            "regression_cases": regression_count,
            "mistake_breakdown": breakdown,
        }

    def _audit(self, event: str, payload: dict[str, Any], severity: str = "INFO") -> None:
        if self.audit_log is not None:
            self.audit_log.append(event, payload, actor="learning_engine", severity=severity)
