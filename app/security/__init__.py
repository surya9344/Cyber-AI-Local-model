"""Security core: audit logging, sanitization, scope guard, and egress gateway."""

from app.security.audit_log import AuditLog, redact_secrets
from app.security.egress_gateway import CapabilityToken, EgressDecision, EgressGateway
from app.security.sanitizer import (
    SanitizedResult,
    detect_injection,
    sanitize_text,
    strip_imperatives,
    wrap_untrusted,
)
from app.security.scope_guard import ScopeDecision, ScopeGuard

__all__ = [
    "AuditLog",
    "CapabilityToken",
    "EgressDecision",
    "EgressGateway",
    "SanitizedResult",
    "ScopeDecision",
    "ScopeGuard",
    "detect_injection",
    "redact_secrets",
    "sanitize_text",
    "strip_imperatives",
    "wrap_untrusted",
]
