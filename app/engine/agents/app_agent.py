"""Safe read-only AppSec static analyzer: Python AST checks, redacted secrets, and dependency hygiene."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from app.engine.agents.base import AgentContext, AgentResult, BaseAgent
from app.schemas import Domain, Severity
from app.security.audit_log import redact_secrets

_SKIP_DIRS = {
    ".git",
    ".agents",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
}
_CODE_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".env", ".cfg", ".ini", ".toml", ".json", ".txt", ".conf", ".yaml", ".yml"}
_MAX_FILE_BYTES = 262_144
_MAX_FILES = 150

_SECRET_PATTERNS: list[tuple[str, re.Pattern[str], Severity]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), Severity.CRITICAL),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), Severity.CRITICAL),
    ("OpenAI-style API Key", re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b"), Severity.HIGH),
    ("Private Key Header", re.compile(r"-----BEGIN\s+(?:RSA|EC|OPENSSH|DSA)?\s*PRIVATE KEY-----"), Severity.CRITICAL),
    (
        "Hardcoded Password/Secret Assignment",
        re.compile(
            r"""\b(?:password|passwd|api_key|apikey|secret_key|client_secret)\s*[:=]\s*['"]([^'"]{6,})['"]""",
            re.IGNORECASE,
        ),
        Severity.HIGH,
    ),
]
_PLACEHOLDER_VALUES = {"changeme", "example", "placeholder", "your_key_here", "xxx", "redacted", "none", "null"}

_CONFIG_DEBUG_RE = re.compile(
    r"\b(?:DEBUG\s*[:=]\s*(?:True|1|yes)|FLASK_DEBUG\s*[:=]\s*(?:1|True)|NODE_ENV\s*[:=]\s*['\"]?development['\"]?|verify\s*=\s*False)\b",
    re.IGNORECASE,
)


def _mask_secret_snippet(line: str) -> str:
    """Strictly redact any potential secret literal before attaching as evidence."""
    redacted = str(redact_secrets(line.strip()))
    redacted = re.sub(r"-----BEGIN[^-]+-----", "[REDACTED_PRIVATE_KEY_HEADER]", redacted)
    return redacted[:140]


def _is_safe_target_file(path: Path, root: Path) -> bool:
    try:
        resolved = path.resolve()
        resolved.relative_to(root.resolve())
    except ValueError:
        return False
    if any(part in _SKIP_DIRS for part in path.parts):
        return False
    if not path.is_file():
        return False
    try:
        if path.stat().st_size > _MAX_FILE_BYTES:
            return False
    except OSError:
        return False
    return True


class _PythonAstVisitor(ast.NodeVisitor):
    """Read-only AST visitor flagging unsafe Python coding patterns without executing code."""

    def __init__(self) -> None:
        self.hits: list[dict[str, Any]] = []

    def visit_Call(self, node: ast.Call) -> None:
        name = self._call_name(node.func)
        if name in {"eval", "exec"}:
            self.hits.append(
                {
                    "rule_id": "APP_PY_DYNAMIC_EXEC",
                    "title": f"Unsafe Dynamic Code Execution ({name})",
                    "severity": Severity.HIGH,
                    "confidence": 0.90,
                    "line": node.lineno,
                    "description": f"Use of {name}() can lead to arbitrary code execution if input is untrusted.",
                    "remediation": f"Replace {name}() with safe parsing (e.g., ast.literal_eval or json.loads).",
                    "refs": ["CWE-94", "OWASP-A03:2021"],
                }
            )
        elif name in {"pickle.loads", "pickle.load"}:
            self.hits.append(
                {
                    "rule_id": "APP_PY_UNSAFE_PICKLE",
                    "title": f"Unsafe Deserialization ({name})",
                    "severity": Severity.HIGH,
                    "confidence": 0.88,
                    "line": node.lineno,
                    "description": "Deserializing untrusted data with pickle can execute arbitrary code.",
                    "remediation": "Use JSON or another data-only serialization format.",
                    "refs": ["CWE-502", "OWASP-A08:2021"],
                }
            )
        elif name.startswith("subprocess.") and self._has_kw_true(node, "shell"):
            self.hits.append(
                {
                    "rule_id": "APP_PY_SUBPROCESS_SHELL",
                    "title": f"Subprocess Invocation with shell=True ({name})",
                    "severity": Severity.HIGH,
                    "confidence": 0.90,
                    "line": node.lineno,
                    "description": "Passing shell=True to subprocess increases risk of command injection.",
                    "remediation": "Pass command arguments as a list with shell=False.",
                    "refs": ["CWE-78", "OWASP-A03:2021"],
                }
            )
        elif name == "yaml.load" and not self._has_safe_loader(node):
            self.hits.append(
                {
                    "rule_id": "APP_PY_UNSAFE_YAML_LOAD",
                    "title": "Unsafe yaml.load() Without SafeLoader",
                    "severity": Severity.HIGH,
                    "confidence": 0.86,
                    "line": node.lineno,
                    "description": "Calling yaml.load() without SafeLoader can instantiate arbitrary Python objects.",
                    "remediation": "Use yaml.safe_load() or pass Loader=yaml.SafeLoader.",
                    "refs": ["CWE-502", "OWASP-A08:2021"],
                }
            )
        elif name in {"hashlib.md5", "hashlib.sha1"}:
            self.hits.append(
                {
                    "rule_id": "APP_PY_WEAK_HASH",
                    "title": f"Weak Cryptographic Hash ({name})",
                    "severity": Severity.MEDIUM,
                    "confidence": 0.78,
                    "line": node.lineno,
                    "description": "MD5 and SHA-1 are vulnerable to collision attacks and unsuitable for security.",
                    "remediation": "Use SHA-256/SHA-384/SHA-512 (or Argon2/scrypt/PBKDF2 for passwords).",
                    "refs": ["CWE-327", "OWASP-A02:2021"],
                }
            )
        elif name == "ssl._create_unverified_context":
            self.hits.append(
                {
                    "rule_id": "APP_PY_UNVERIFIED_TLS",
                    "title": "TLS Certificate Verification Disabled",
                    "severity": Severity.HIGH,
                    "confidence": 0.92,
                    "line": node.lineno,
                    "description": "Disabling TLS certificate verification enables man-in-the-middle attacks.",
                    "remediation": "Use ssl.create_default_context() with certificate verification enabled.",
                    "refs": ["CWE-295", "OWASP-A07:2021"],
                }
            )
        elif name in {"random.random", "random.randint", "random.choice"}:
            self.hits.append(
                {
                    "rule_id": "APP_PY_WEAK_RANDOM",
                    "title": f"Non-Cryptographic PRNG Usage ({name})",
                    "severity": Severity.LOW,
                    "confidence": 0.55,
                    "line": node.lineno,
                    "description": "Python's random module is not suitable for security tokens, nonces, or passwords.",
                    "remediation": "Use the stdlib 'secrets' module for any security-sensitive randomness.",
                    "refs": ["CWE-338", "OWASP-A02:2021"],
                }
            )
        self.generic_visit(node)

    @staticmethod
    def _call_name(node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parts = [node.attr]
            cur = node.value
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                parts.append(cur.id)
            return ".".join(reversed(parts))
        return ""

    @staticmethod
    def _has_kw_true(node: ast.Call, kw_name: str) -> bool:
        for kw in node.keywords:
            if kw.arg == kw_name and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                return True
        return False

    @staticmethod
    def _has_safe_loader(node: ast.Call) -> bool:
        for kw in node.keywords:
            if kw.arg == "Loader":
                text = ast.unparse(kw.value) if hasattr(ast, "unparse") else ""
                if "SafeLoader" in text or "CSafeLoader" in text:
                    return True
        return False


class AppSecAgent(BaseAgent):
    """Performs read-only static code/AST checks, redacted secret detection, and manifest hygiene."""

    name = "app_agent"
    stage = "appsec_static"
    role = "Application Security Reviewer"

    def run(self, context: AgentContext) -> AgentResult:
        findings = []
        files_scanned = 0

        # 1. Inspect optional target_path (strictly read-only, bounded)
        target_path_str = context.request.target_path
        if target_path_str:
            target_path = Path(target_path_str).expanduser().resolve()
            if not target_path.exists():
                context.record_gap("app", "target_path", f"Path does not exist: {target_path}")
            else:
                root = target_path if target_path.is_dir() else target_path.parent
                candidates = [target_path] if target_path.is_file() else self._collect_files(target_path)
                for fpath in candidates[:_MAX_FILES]:
                    if not _is_safe_target_file(fpath, root):
                        continue
                    files_scanned += 1
                    findings.extend(self._scan_file(context, fpath))
        else:
            context.record_gap("app", "target_path", "No target_path supplied; static source scan skipped.")

        # 2. Analyze optional config_text for insecure app debug flags or redacted secrets
        if context.request.config_text and context.request.config_text.strip():
            findings.extend(self._scan_text_block(context, context.request.config_text, "input:config_text"))

        summary = f"Scanned {files_scanned} file(s); emitted {len(findings)} AppSec finding(s)."
        return AgentResult(
            agent=self.name,
            stage=self.stage,
            ok=True,
            findings=findings,
            summary=summary,
            metadata={"files_scanned": files_scanned},
        )

    def _collect_files(self, root: Path) -> list[Path]:
        collected: list[Path] = []
        for path in root.rglob("*"):
            if len(collected) >= _MAX_FILES:
                break
            if any(part in _SKIP_DIRS for part in path.parts):
                continue
            if path.is_file() and (path.suffix.lower() in _CODE_EXTS or path.name in {"requirements.txt", "package.json", ".env"}):
                collected.append(path)
        return collected

    def _scan_file(self, context: AgentContext, fpath: Path) -> list[Any]:
        try:
            raw = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        results = []
        rel_loc = str(fpath)

        # Python AST analysis
        if fpath.suffix.lower() == ".py":
            try:
                tree = ast.parse(raw, filename=str(fpath))
                visitor = _PythonAstVisitor()
                visitor.visit(tree)
                for hit in visitor.hits:
                    f = self.make_finding(
                        context,
                        rule_id=hit["rule_id"],
                        title=hit["title"],
                        domain=Domain.APP,
                        severity=hit["severity"],
                        confidence=hit["confidence"],
                        description=hit["description"],
                        evidence=f"{fpath.name}:{hit['line']} matched static AST check",
                        location=f"{rel_loc}:{hit['line']}",
                        remediation=hit["remediation"],
                        framework_refs=hit["refs"],
                        metadata={"category": "static_ast", "line": hit["line"]},
                    )
                    results.append(f)
                    self.emit_finding(context, f)
            except SyntaxError:
                context.record_gap("app", f"ast_parse:{fpath.name}", "Python syntax error prevented AST check")

        # Secret & debug text checks (always redacted!)
        results.extend(self._scan_text_block(context, raw, rel_loc))

        # Dependency manifest hygiene
        if fpath.name == "requirements.txt":
            results.extend(self._audit_requirements(context, raw, rel_loc))
        elif fpath.name == "package.json":
            results.extend(self._audit_package_json(context, raw, rel_loc))

        return results

    def _scan_text_block(self, context: AgentContext, text: str, location: str) -> list[Any]:
        results = []
        seen_rules_lines: set[tuple[str, int]] = set()
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for label, pat, sev in _SECRET_PATTERNS:
                m = pat.search(stripped)
                if m:
                    # Skip obvious placeholder assignments
                    if m.groups() and m.group(1).lower() in _PLACEHOLDER_VALUES:
                        continue
                    key = (f"APP_SECRET_{label}", idx)
                    if key in seen_rules_lines:
                        continue
                    seen_rules_lines.add(key)
                    f = self.make_finding(
                        context,
                        rule_id="APP_HARDCODED_SECRET",
                        title=f"Possible Hardcoded Secret ({label})",
                        domain=Domain.APP,
                        severity=sev,
                        confidence=0.82,
                        description="Hardcoded credential or token pattern detected. Matched value is strictly redacted.",
                        evidence=f"line {idx}: {_mask_secret_snippet(stripped)}",
                        location=f"{location}:{idx}",
                        remediation="Rotate the credential immediately and load secrets from environment variables or a secret manager.",
                        framework_refs=["OWASP-A02:2021", "CWE-798"],
                        metadata={"category": "secret_scan", "secret_type": label, "redacted": True},
                    )
                    results.append(f)
                    self.emit_finding(context, f)
                    break

            if _CONFIG_DEBUG_RE.search(stripped):
                f = self.make_finding(
                    context,
                    rule_id="APP_INSECURE_DEBUG_OR_TLS",
                    title="Insecure Debug or Disabled TLS Flag in Configuration",
                    domain=Domain.APP,
                    severity=Severity.MEDIUM,
                    confidence=0.76,
                    description="Configuration enables debug mode or disables TLS certificate verification.",
                    evidence=f"line {idx}: {_mask_secret_snippet(stripped)}",
                    location=f"{location}:{idx}",
                    remediation="Disable debug flags and enforce TLS verification in production configurations.",
                    framework_refs=["OWASP-A05:2021", "CWE-489"],
                    metadata={"category": "app_config"},
                )
                results.append(f)
                self.emit_finding(context, f)
        return results

    def _audit_requirements(self, context: AgentContext, text: str, location: str) -> list[Any]:
        unpinned = []
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            if "==" not in line:
                unpinned.append(line[:60])
        if unpinned:
            f = self.make_finding(
                context,
                rule_id="APP_DEP_UNPINNED_PYTHON",
                title=f"Unpinned Python Dependencies ({len(unpinned)} package(s))",
                domain=Domain.APP,
                severity=Severity.LOW,
                confidence=0.80,
                description="Unpinned requirements reduce build reproducibility and increase supply-chain drift risk.",
                evidence=f"Unpinned: {', '.join(unpinned[:8])}",
                location=location,
                remediation="Pin exact package versions (e.g., package==1.2.3) and consider hash-checking.",
                framework_refs=["OWASP-A06:2021", "NIST-SA-10"],
                metadata={"category": "supply_chain", "count": len(unpinned)},
            )
            self.emit_finding(context, f)
            return [f]
        return []

    def _audit_package_json(self, context: AgentContext, text: str, location: str) -> list[Any]:
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            return []
        if not isinstance(doc, dict):
            return []
        wildcards = []
        for section in ("dependencies", "devDependencies"):
            deps = doc.get(section, {})
            if isinstance(deps, dict):
                for pkg, ver in deps.items():
                    ver_s = str(ver).strip()
                    if ver_s in {"*", "latest", ""} or ver_s.startswith(("http://", "git+http://")):
                        wildcards.append(f"{pkg}:{ver_s}")
        if wildcards:
            f = self.make_finding(
                context,
                rule_id="APP_DEP_UNPINNED_NPM",
                title=f"Unbounded or Insecure npm Dependency Specifiers ({len(wildcards)})",
                domain=Domain.APP,
                severity=Severity.MEDIUM,
                confidence=0.82,
                description="Wildcard, 'latest', or plaintext http dependency specs increase supply-chain risk.",
                evidence=f"Entries: {', '.join(wildcards[:8])}",
                location=location,
                remediation="Pin explicit versions, commit package-lock.json, and use HTTPS registry URLs.",
                framework_refs=["OWASP-A06:2021"],
                metadata={"category": "supply_chain", "count": len(wildcards)},
            )
            self.emit_finding(context, f)
            return [f]
        return []
