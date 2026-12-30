"""Read-only local OS posture, permissions, environment hygiene, and socket discovery agent."""

from __future__ import annotations

import ipaddress
import os
import platform
import stat
import sys
from pathlib import Path
from typing import Any

from app.engine.agents.base import AgentContext, AgentResult, BaseAgent
from app.schemas import Domain, Severity

_SENSITIVE_ENV_SUBSTRINGS = (
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "AWS_SECRET",
    "API_KEY",
)
_DEBUG_ENV_KEYS = ("DEBUG", "FLASK_DEBUG", "DJANGO_DEBUG", "NODE_ENV", "PYTHONDEBUG")


def _decode_proc_hex_addr(hex_ip: str, is_v6: bool) -> str:
    """Decode little-endian hex IP address from /proc/net/tcp{,6}."""
    try:
        if not is_v6:
            octets = [str(int(hex_ip[i : i + 2], 16)) for i in (6, 4, 2, 0)]
            return ".".join(octets)
        # /proc/net/tcp6 stores four 32-bit little-endian words
        raw = b""
        for word_idx in range(0, 32, 8):
            word = bytes.fromhex(hex_ip[word_idx : word_idx + 8])
            raw += word[::-1]
        addr = ipaddress.IPv6Address(raw)
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    except Exception:
        return hex_ip


def discover_listening_ports() -> list[dict[str, Any]]:
    """Read-only discovery of listening TCP sockets via /proc/net/tcp{,6}."""
    sockets: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    sources = (("/proc/net/tcp", False, "tcp"), ("/proc/net/tcp6", True, "tcp6"))
    for path_str, is_v6, proto in sources:
        p = Path(path_str)
        if not p.exists():
            continue
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            state = parts[3]
            if state != "0A":  # TCP_LISTEN
                continue
            local_ep = parts[1]
            if ":" not in local_ep:
                continue
            hex_ip, hex_port = local_ep.split(":", 1)
            try:
                port = int(hex_port, 16)
            except ValueError:
                continue
            addr = _decode_proc_hex_addr(hex_ip, is_v6)
            key = (addr, port, proto)
            if key in seen:
                continue
            seen.add(key)
            sockets.append({"addr": addr, "port": port, "proto": proto})
    sockets.sort(key=lambda s: (s["port"], s["addr"]))
    return sockets


class OsAgent(BaseAgent):
    """Performs safe, read-only local operating system posture checks."""

    name = "os_agent"
    stage = "os_posture"
    role = "OS Security Auditor"

    def run(self, context: AgentContext) -> AgentResult:
        findings = []
        os_info = {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version()[:120],
            "machine": platform.machine(),
            "python_version": sys.version.split()[0],
            "uid": getattr(os, "getuid", lambda: -1)(),
            "is_root": (getattr(os, "getuid", lambda: -1)() == 0),
        }
        context.os_info = os_info

        # Discover listening sockets once so NetworkAgent can reuse them
        ports = discover_listening_ports()
        context.listening_ports = ports
        if not ports and not Path("/proc/net/tcp").exists():
            context.record_gap("os", "listening_sockets", "/proc/net/tcp unavailable on this platform")

        # 1. Check if running as root/privileged user
        if os_info["is_root"]:
            f = self.make_finding(
                context,
                rule_id="OS_RUNNING_AS_ROOT",
                title="Process Running with Root Privileges",
                domain=Domain.OS,
                severity=Severity.HIGH,
                confidence=0.95,
                description="Running CyberGuard or application services as UID 0 expands blast radius.",
                evidence=f"effective uid={os_info['uid']} on {os_info['system']} {os_info['release']}",
                location="runtime:process",
                remediation="Run the service under a dedicated unprivileged user account.",
                framework_refs=["CIS-Linux-5.4", "NIST-AC-6"],
                metadata={"category": "os_posture"},
            )
            findings.append(f)
            self.emit_finding(context, f)

        # 2. Environment hygiene: flag suspiciously exposed debug/secret KEY NAMES only (never values!)
        exposed_secret_keys = sorted(
            k for k in os.environ if any(sub in k.upper() for sub in _SENSITIVE_ENV_SUBSTRINGS)
        )
        if exposed_secret_keys:
            f = self.make_finding(
                context,
                rule_id="OS_ENV_SECRET_KEYS_PRESENT",
                title="Sensitive Credential Keys Present in Process Environment",
                domain=Domain.OS,
                severity=Severity.INFO,
                confidence=0.72,
                description=(
                    "Environment contains key names commonly associated with secrets/tokens. "
                    "Values are intentionally never read or logged."
                ),
                evidence=f"Key names detected ({len(exposed_secret_keys)}): {', '.join(exposed_secret_keys[:12])}",
                location="runtime:env",
                remediation="Verify secrets are scoped minimally, rotated regularly, and never dumped in logs.",
                framework_refs=["OWASP-A02:2021", "CWE-526"],
                metadata={"category": "os_env", "key_count": len(exposed_secret_keys)},
            )
            findings.append(f)
            self.emit_finding(context, f)

        debug_flags = []
        for key in _DEBUG_ENV_KEYS:
            val = os.environ.get(key, "").strip().lower()
            if key == "NODE_ENV" and val == "development":
                debug_flags.append(f"{key}={val}")
            elif key != "NODE_ENV" and val in {"1", "true", "yes", "on"}:
                debug_flags.append(f"{key}=enabled")
        if debug_flags:
            f = self.make_finding(
                context,
                rule_id="OS_DEBUG_ENV_ENABLED",
                title="Debug Environment Flag Enabled",
                domain=Domain.OS,
                severity=Severity.LOW,
                confidence=0.80,
                description="Debug flags in production environments can leak stack traces or internal state.",
                evidence=f"Flags: {', '.join(debug_flags)}",
                location="runtime:env",
                remediation="Disable debug environment flags in production deployments.",
                framework_refs=["OWASP-A05:2021"],
                metadata={"category": "os_env"},
            )
            findings.append(f)
            self.emit_finding(context, f)

        # 3. File permission checks on runtime data dir, optional .env, and optional ~/.ssh
        check_paths = [
            (context.settings.DATA_DIR, "data_dir", True),
            (Path.cwd() / ".env", "dotenv", False),
            (Path.home() / ".ssh" / "config", "ssh_config", False),
        ]
        for path, label, is_dir in check_paths:
            if not path.exists():
                continue
            try:
                mode = path.stat().st_mode
            except OSError:
                continue
            world_writable = bool(mode & stat.S_IWOTH)
            world_readable = bool(mode & stat.S_IROTH)
            octal_mode = oct(stat.S_IMODE(mode))
            if world_writable:
                f = self.make_finding(
                    context,
                    rule_id="OS_WORLD_WRITABLE_PATH",
                    title=f"World-Writable Sensitive Path ({label})",
                    domain=Domain.OS,
                    severity=Severity.HIGH,
                    confidence=0.90,
                    description="World-writable configuration or data paths allow unauthorized local tampering.",
                    evidence=f"path={path.name} mode={octal_mode}",
                    location=str(path),
                    remediation=f"Restrict permissions using 'chmod {'750' if is_dir else '600'} {path}'.",
                    framework_refs=["CIS-Linux-6.1", "CWE-732"],
                    metadata={"category": "os_permissions", "mode": octal_mode},
                )
                findings.append(f)
                self.emit_finding(context, f)
            elif label == "dotenv" and world_readable:
                f = self.make_finding(
                    context,
                    rule_id="OS_ENV_FILE_WORLD_READABLE",
                    title="World-Readable .env File Detected",
                    domain=Domain.OS,
                    severity=Severity.MEDIUM,
                    confidence=0.88,
                    description="A world-readable .env file exposes configuration secrets to other local users.",
                    evidence=f"path={path.name} mode={octal_mode}",
                    location=str(path),
                    remediation="Restrict permissions using 'chmod 600 .env'.",
                    framework_refs=["CWE-732", "OWASP-A05:2021"],
                    metadata={"category": "os_permissions", "mode": octal_mode},
                )
                findings.append(f)
                self.emit_finding(context, f)

        summary = (
            f"Audited {os_info['system']} {os_info['release']} ({os_info['machine']}), "
            f"discovered {len(ports)} listening TCP socket(s), {len(findings)} OS finding(s)."
        )
        return AgentResult(
            agent=self.name,
            stage=self.stage,
            ok=True,
            findings=findings,
            summary=summary,
            metadata={"os_info": os_info, "listening_ports_count": len(ports)},
        )
