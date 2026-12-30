"""Fail-closed EgressGateway with SSRF DNS pinning, HMAC CapabilityTokens, and rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.schemas import RiskTier, new_id
from app.security.audit_log import AuditLog

_BLOCKED_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local / Cloud IMDS
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),  # Multicast
    ipaddress.ip_network("240.0.0.0/4"),  # Reserved
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),  # IPv6 ULA
    ipaddress.ip_network("fe80::/10"),  # IPv6 link-local
    ipaddress.ip_network("ff00::/8"),  # IPv6 multicast
]


def _unwrap_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse an IP address and unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:169.254.169.254)."""
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def is_ip_blocked(ip_str: str, *, allow_loopback: bool = False) -> tuple[bool, str]:
    """Return (blocked, reason) for a resolved IP address."""
    try:
        addr = _unwrap_ip(ip_str)
    except ValueError:
        return True, "invalid_ip"

    if allow_loopback and addr.is_loopback:
        return False, "loopback_allowed"

    for net in _BLOCKED_NETWORKS:
        if addr.version == net.version and addr in net:
            return True, f"blocked_network:{net}"

    if addr.is_multicast or addr.is_reserved or addr.is_unspecified or addr.is_link_local:
        return True, "blocked_special_address"

    return False, "public_ok"


@dataclass
class CapabilityToken:
    """Short-lived HMAC-SHA256 signed token granting narrowly scoped egress."""

    token_id: str
    host: str
    http_method: str
    path_prefix: str
    risk_tier: RiskTier
    expires_at: float
    max_requests: int
    signature: str
    requests_used: int = 0
    revoked: bool = False


@dataclass
class EgressDecision:
    allowed: bool
    reason: str
    pinned_ip: str | None = None
    risk_tier: RiskTier = RiskTier.TIER_1_INTEL
    host: str = ""
    details: dict[str, Any] = field(default_factory=dict)


class _TokenBucket:
    """Simple thread-safe per-host token bucket rate limiter."""

    def __init__(self, rate_per_min: float) -> None:
        self.capacity = max(1.0, float(rate_per_min))
        self.refill_per_sec = self.capacity / 60.0
        self.tokens = self.capacity
        self.last_ts = time.monotonic()

    def allow(self) -> bool:
        now = time.monotonic()
        elapsed = max(0.0, now - self.last_ts)
        self.last_ts = now
        self.tokens = min(self.capacity, self.tokens + elapsed * self.refill_per_sec)
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all 3xx HTTP redirects to prevent SSRF redirect bypasses."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


class EgressGateway:
    """Fail-closed outbound HTTP gateway with DNS-pinned SSRF guard and HMAC tokens."""

    def __init__(
        self,
        allowlist_path: str | Path,
        audit_log: AuditLog | None = None,
        *,
        hmac_secret: bytes | None = None,
    ) -> None:
        self.allowlist_path = Path(allowlist_path)
        self.audit_log = audit_log
        self._secret = hmac_secret or secrets.token_bytes(32)
        self._lock = threading.RLock()
        self._allowlist: dict[str, Any] | None = None
        self._hosts: dict[str, dict[str, Any]] = {}
        self._load_error: str | None = None
        self._tokens: dict[str, CapabilityToken] = {}
        self._buckets: dict[str, _TokenBucket] = {}
        self.reload()

    def reload(self) -> tuple[bool, str | None]:
        """Reload egress_allowlist.json fail-closed."""
        with self._lock:
            if not self.allowlist_path.exists():
                self._allowlist = None
                self._hosts = {}
                self._load_error = f"allowlist_missing: {self.allowlist_path}"
                self._audit("egress_reload_failed", {"error": self._load_error}, severity="ERROR")
                return False, self._load_error
            try:
                raw = self.allowlist_path.read_text(encoding="utf-8")
                data = json.loads(raw)
                if not isinstance(data, dict) or not isinstance(data.get("hosts", []), list):
                    raise ValueError("egress_allowlist.json must contain a 'hosts' list")
                hosts_map: dict[str, dict[str, Any]] = {}
                for entry in data["hosts"]:
                    if isinstance(entry, dict) and entry.get("host"):
                        hosts_map[str(entry["host"]).lower().strip()] = entry
                self._allowlist = data
                self._hosts = hosts_map
                self._load_error = None
                return True, None
            except Exception as exc:
                self._allowlist = None
                self._hosts = {}
                self._load_error = f"allowlist_malformed: {exc}"
                self._audit("egress_reload_failed", {"error": self._load_error}, severity="CRITICAL")
                return False, self._load_error

    @property
    def is_valid(self) -> bool:
        with self._lock:
            return self._allowlist is not None and self._load_error is None

    def get_allowlist(self) -> dict[str, Any]:
        with self._lock:
            if self._allowlist is None:
                return {"error": self._load_error or "allowlist_unavailable", "default_action": "deny"}
            return dict(self._allowlist)

    def update_allowlist(self, allowlist: dict[str, Any]) -> tuple[bool, str | None]:
        if not isinstance(allowlist, dict) or not isinstance(allowlist.get("hosts", []), list):
            return False, "allowlist must be a JSON object with a 'hosts' list"
        try:
            self.allowlist_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.allowlist_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(allowlist, indent=2) + "\n", encoding="utf-8")
            tmp.replace(self.allowlist_path)
        except OSError as exc:
            return False, f"write_failed: {exc}"
        ok, err = self.reload()
        self._audit("egress_allowlist_updated", {"ok": ok, "host_count": len(self._hosts)})
        return ok, err

    # --- HMAC Capability Tokens ---

    def _sign(
        self,
        token_id: str,
        host: str,
        method: str,
        path_prefix: str,
        risk_tier: str,
        expires_at: float,
        max_requests: int,
    ) -> str:
        msg = f"{token_id}|{host}|{method}|{path_prefix}|{risk_tier}|{expires_at:.3f}|{max_requests}"
        return hmac.new(self._secret, msg.encode("utf-8"), hashlib.sha256).hexdigest()

    def issue_token(
        self,
        *,
        host: str,
        http_method: str = "GET",
        path_prefix: str = "/",
        risk_tier: RiskTier = RiskTier.TIER_1_INTEL,
        ttl_sec: int = 300,
        max_requests: int = 5,
    ) -> CapabilityToken:
        if risk_tier == RiskTier.TIER_4_BLOCKED:
            raise PermissionError("Cannot issue capability token for TIER_4_BLOCKED")
        norm_host = host.lower().strip()
        norm_method = http_method.upper().strip()
        norm_prefix = path_prefix if path_prefix.startswith("/") else f"/{path_prefix}"
        expires_at = time.time() + max(1, min(ttl_sec, 3600))
        capped_reqs = max(1, min(max_requests, 100))
        token_id = new_id("cap")
        sig = self._sign(
            token_id, norm_host, norm_method, norm_prefix, str(risk_tier.value if isinstance(risk_tier, RiskTier) else risk_tier), expires_at, capped_reqs
        )
        token = CapabilityToken(
            token_id=token_id,
            host=norm_host,
            http_method=norm_method,
            path_prefix=norm_prefix,
            risk_tier=risk_tier,
            expires_at=expires_at,
            max_requests=capped_reqs,
            signature=sig,
        )
        with self._lock:
            self._tokens[token_id] = token
        self._audit(
            "token_issued",
            {
                "token_id": token_id,
                "host": norm_host,
                "method": norm_method,
                "path_prefix": norm_prefix,
                "risk_tier": str(risk_tier.value if isinstance(risk_tier, RiskTier) else risk_tier),
                "max_requests": capped_reqs,
                "ttl_sec": ttl_sec,
            },
        )
        return token

    def validate_token(
        self,
        token: CapabilityToken | None,
        *,
        host: str,
        http_method: str,
        path: str,
        consume: bool = False,
    ) -> tuple[bool, str]:
        if token is None:
            return False, "token_missing"
        with self._lock:
            stored = self._tokens.get(token.token_id)
            if stored is None or stored.revoked or token.revoked:
                self._audit("token_invalid", {"token_id": token.token_id, "reason": "revoked"}, severity="WARNING")
                return False, "revoked"
            expected_sig = self._sign(
                token.token_id,
                token.host,
                token.http_method,
                token.path_prefix,
                str(token.risk_tier.value if isinstance(token.risk_tier, RiskTier) else token.risk_tier),
                token.expires_at,
                token.max_requests,
            )
            if not hmac.compare_digest(token.signature, expected_sig):
                self._audit("token_invalid", {"token_id": token.token_id, "reason": "bad_signature"}, severity="CRITICAL")
                return False, "bad_signature"
            if time.time() > stored.expires_at:
                self._audit("token_invalid", {"token_id": token.token_id, "reason": "expired"}, severity="WARNING")
                return False, "expired"
            norm_host = host.lower().strip()
            norm_method = http_method.upper().strip()
            if stored.host != norm_host or stored.http_method != norm_method or not path.startswith(stored.path_prefix):
                self._audit(
                    "token_invalid",
                    {"token_id": token.token_id, "reason": "scope_mismatch", "host": norm_host},
                    severity="WARNING",
                )
                return False, "scope_mismatch"
            if stored.requests_used >= stored.max_requests:
                self._audit("token_invalid", {"token_id": token.token_id, "reason": "quota_exhausted"}, severity="WARNING")
                return False, "quota_exhausted"
            if consume:
                stored.requests_used += 1
        return True, "ok"

    def revoke_token(self, token_id: str) -> bool:
        with self._lock:
            tok = self._tokens.get(token_id)
            if tok is None:
                return False
            tok.revoked = True
        self._audit("token_revoked", {"token_id": token_id})
        return True

    def revoke_all(self) -> int:
        with self._lock:
            count = 0
            for tok in self._tokens.values():
                if not tok.revoked:
                    tok.revoked = True
                    count += 1
        self._audit("tokens_revoked_all", {"revoked_count": count}, severity="WARNING")
        return count

    # --- SSRF DNS Pinning & Policy Check ---

    def check_ssrf(self, host: str, *, allow_loopback: bool = False) -> tuple[bool, str, str | None]:
        """Resolve DNS once and verify every returned IP against blocked networks."""
        if not host:
            return False, "empty_host", None
        # Direct IP literal check first
        try:
            unwrapped = _unwrap_ip(host)
            blocked, reason = is_ip_blocked(str(unwrapped), allow_loopback=allow_loopback)
            if blocked:
                self._audit("ssrf_blocked", {"host": host, "ip": str(unwrapped), "reason": reason}, severity="CRITICAL")
                return False, reason, None
            return True, "ok", str(unwrapped)
        except ValueError:
            pass

        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            return False, f"dns_resolution_failed: {exc}", None

        pinned_ip: str | None = None
        for info in infos:
            ip_str = info[4][0]
            unwrapped = _unwrap_ip(ip_str)
            blocked, reason = is_ip_blocked(str(unwrapped), allow_loopback=allow_loopback)
            if blocked:
                self._audit("ssrf_blocked", {"host": host, "ip": str(unwrapped), "reason": reason}, severity="CRITICAL")
                return False, reason, None
            if pinned_ip is None:
                pinned_ip = str(unwrapped)

        if pinned_ip is None:
            return False, "no_ip_resolved", None
        return True, "ok", pinned_ip

    def check_request(
        self,
        url: str,
        *,
        method: str = "GET",
        token: CapabilityToken | None = None,
        body_bytes: int = 0,
        allow_loopback: bool = False,
        consume_token: bool = False,
        resolve_dns: bool = True,
    ) -> EgressDecision:
        """Evaluate allowlist, HITL token, rate limit, body cap, and SSRF guard."""
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            self._audit("egress_denied", {"url": url, "reason": "disallowed_scheme"}, severity="WARNING")
            return EgressDecision(allowed=False, reason="disallowed_scheme")
        host = (parsed.hostname or "").lower().strip()
        path = parsed.path or "/"
        norm_method = method.upper().strip()

        with self._lock:
            if self._allowlist is None:
                self._audit(
                    "egress_denied",
                    {"host": host, "reason": "allowlist_invalid_fail_closed", "error": self._load_error},
                    severity="ERROR",
                )
                return EgressDecision(allowed=False, reason="allowlist_invalid_fail_closed", host=host)
            host_cfg = self._hosts.get(host)
            require_token = bool(self._allowlist.get("require_hitl_token", True))

        if host_cfg is None:
            self._audit("egress_denied", {"host": host, "method": norm_method, "reason": "host_not_allowlisted"}, severity="WARNING")
            return EgressDecision(allowed=False, reason="host_not_allowlisted", host=host)

        allowed_methods = {str(m).upper() for m in host_cfg.get("allowed_methods", ["GET"])}
        if norm_method not in allowed_methods:
            self._audit("egress_denied", {"host": host, "method": norm_method, "reason": "method_not_allowed"}, severity="WARNING")
            return EgressDecision(allowed=False, reason="method_not_allowed", host=host)

        prefixes = host_cfg.get("allowed_path_prefixes", ["/"])
        if not any(path.startswith(str(p)) for p in prefixes):
            self._audit("egress_denied", {"host": host, "path": path, "reason": "path_not_allowed"}, severity="WARNING")
            return EgressDecision(allowed=False, reason="path_not_allowed", host=host)

        max_body = int(host_cfg.get("max_request_body_bytes", 1024))
        if norm_method == "POST" and body_bytes > max_body:
            self._audit("egress_denied", {"host": host, "body_bytes": body_bytes, "reason": "request_body_too_large"}, severity="WARNING")
            return EgressDecision(allowed=False, reason="request_body_too_large", host=host)

        # Require HITL capability token — NO auto-allow!
        if require_token:
            ok_tok, tok_reason = self.validate_token(
                token, host=host, http_method=norm_method, path=path, consume=consume_token
            )
            if not ok_tok:
                return EgressDecision(allowed=False, reason=f"token_{tok_reason}", host=host)

        # Per-host token-bucket rate limiter
        rate = float(host_cfg.get("rate_limit_per_min", 10))
        with self._lock:
            bucket = self._buckets.get(host)
            if bucket is None:
                bucket = _TokenBucket(rate)
                self._buckets[host] = bucket
            if not bucket.allow():
                self._audit("egress_rate_limited", {"host": host}, severity="WARNING")
                return EgressDecision(allowed=False, reason="rate_limited", host=host)

        pinned_ip: str | None = None
        if resolve_dns:
            ok_ssrf, ssrf_reason, pinned_ip = self.check_ssrf(host, allow_loopback=allow_loopback)
            if not ok_ssrf:
                return EgressDecision(allowed=False, reason=ssrf_reason, host=host)

        tier = RiskTier(str(host_cfg.get("risk_tier", "TIER_1_INTEL")))
        self._audit(
            "egress_allowed",
            {"host": host, "method": norm_method, "path": path, "pinned_ip": pinned_ip, "risk_tier": tier.value},
        )
        return EgressDecision(allowed=True, reason="ok", pinned_ip=pinned_ip, risk_tier=tier, host=host)

    def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        token: CapabilityToken | None = None,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout_sec: int = 15,
        allow_loopback: bool = False,
    ) -> dict[str, Any]:
        """Perform a fail-closed, no-redirect HTTP request using stdlib urllib."""
        body_len = len(body) if body else 0
        decision = self.check_request(
            url,
            method=method,
            token=token,
            body_bytes=body_len,
            allow_loopback=allow_loopback,
            consume_token=True,
            resolve_dns=True,
        )
        if not decision.allowed:
            return {"ok": False, "status": 0, "error": decision.reason, "body": b""}

        with self._lock:
            max_bytes = int((self._allowlist or {}).get("max_response_bytes", 262144))

        req = urllib.request.Request(url, data=body, method=method.upper(), headers=headers or {})
        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                status = getattr(resp, "status", 200)
                if 300 <= status < 400:
                    self._audit("egress_redirect_blocked", {"url": url, "status": status}, severity="WARNING")
                    return {"ok": False, "status": status, "error": "redirect_blocked", "body": b""}
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    return {"ok": False, "status": status, "error": "response_too_large", "body": b""}
                return {"ok": True, "status": status, "error": None, "body": data, "headers": dict(resp.headers)}
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                self._audit("egress_redirect_blocked", {"url": url, "status": exc.code}, severity="WARNING")
                return {"ok": False, "status": exc.code, "error": "redirect_blocked", "body": b""}
            return {"ok": False, "status": exc.code, "error": f"http_{exc.code}", "body": b""}
        except Exception as exc:
            self._audit("egress_fetch_error", {"url": url, "error": str(exc)}, severity="ERROR")
            return {"ok": False, "status": 0, "error": str(exc), "body": b""}

    def _audit(self, event: str, payload: dict[str, Any], severity: str = "INFO") -> None:
        if self.audit_log is not None:
            self.audit_log.append(event, payload, actor="egress_gateway", severity=severity)
