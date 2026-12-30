"""Environment-based configuration and safe default data initialization."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_SCOPE_POLICY: dict[str, Any] = {
    "version": "1.0.0",
    "mode": "local_only",
    "allowed_hosts": ["127.0.0.1", "localhost", "::1"],
    "allowed_cidrs": ["127.0.0.0/8", "::1/128"],
    "external_targets_require_hitl": True,
    "allow_tier3_active": False,
    "blocked_actions": [
        "exploit_delivery",
        "brute_force",
        "dos_flood",
        "credential_harvesting",
        "lateral_movement",
        "arbitrary_external_post",
    ],
}

DEFAULT_EGRESS_ALLOWLIST: dict[str, Any] = {
    "version": "1.0.0",
    "default_action": "deny",
    "follow_redirects": False,
    "require_hitl_token": True,
    "max_response_bytes": 262144,
    "default_timeout_sec": 15,
    "hosts": [
        {
            "host": "www.cisa.gov",
            "risk_tier": "TIER_1_INTEL",
            "allowed_methods": ["GET", "HEAD"],
            "allowed_path_prefixes": ["/sites/default/files/feeds/"],
            "rate_limit_per_min": 10,
            "description": "CISA Known Exploited Vulnerabilities (KEV) JSON catalog",
        },
        {
            "host": "services.nvd.nist.gov",
            "risk_tier": "TIER_1_INTEL",
            "allowed_methods": ["GET"],
            "allowed_path_prefixes": ["/rest/json/cves/2.0"],
            "rate_limit_per_min": 10,
            "description": "NIST NVD API 2.0 passive CVE metadata lookup",
        },
        {
            "host": "api.osv.dev",
            "risk_tier": "TIER_1_INTEL",
            "allowed_methods": ["POST", "GET"],
            "allowed_path_prefixes": ["/v1/query", "/v1/vulns/"],
            "max_request_body_bytes": 1024,
            "rate_limit_per_min": 20,
            "description": "OSV API schema-locked package vulnerability lookup (max 1KB POST)",
        },
    ],
}


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_path(name: str, default: Path) -> Path:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return Path(raw).expanduser().resolve()


@dataclass
class Settings:
    """Central runtime configuration loaded from environment variables."""

    APP_NAME: str = "CyberGuard Multi-Agent AI"
    VERSION: str = "1.0.0"
    HOST: str = field(default_factory=lambda: os.environ.get("CYBERGUARD_HOST", "127.0.0.1"))
    PORT: int = field(default_factory=lambda: _env_int("CYBERGUARD_PORT", 8000))

    DATA_DIR: Path = field(
        default_factory=lambda: _env_path("CYBERGUARD_DATA_DIR", PROJECT_ROOT / "data")
    )
    PROMPTS_DIR: Path = field(
        default_factory=lambda: _env_path("CYBERGUARD_PROMPTS_DIR", PROJECT_ROOT / "prompts")
    )

    DEFAULT_MAX_STEPS: int = field(
        default_factory=lambda: _env_int("CYBERGUARD_MAX_STEPS", 12)
    )
    DEFAULT_TIMEOUT_SEC: int = field(
        default_factory=lambda: _env_int("CYBERGUARD_TIMEOUT_SEC", 120)
    )

    LLM_PROVIDER: str = field(
        default_factory=lambda: os.environ.get("CYBERGUARD_LLM_PROVIDER", "offline").strip().lower()
    )
    OLLAMA_HOST: str = field(
        default_factory=lambda: os.environ.get("OLLAMA_HOST", "127.0.0.1:11434").strip()
    )
    OLLAMA_MODEL: str = field(
        default_factory=lambda: os.environ.get("CYBERGUARD_OLLAMA_MODEL", "qwen3:8b").strip()
    )
    LLM_TIMEOUT_SEC: int = field(
        default_factory=lambda: _env_int("CYBERGUARD_LLM_TIMEOUT_SEC", 90)
    )

    OPENAI_COMPAT_BASE_URL: str = field(
        default_factory=lambda: os.environ.get("CYBERGUARD_OPENAI_BASE_URL", "").strip()
    )
    OPENAI_COMPAT_MODEL: str = field(
        default_factory=lambda: os.environ.get("CYBERGUARD_OPENAI_MODEL", "").strip()
    )
    OPENAI_COMPAT_API_KEY: str = field(
        default_factory=lambda: os.environ.get("OPENAI_COMPAT_API_KEY", "").strip()
    )

    DB_PATH: Path = field(init=False)
    AUDIT_LOG_PATH: Path = field(init=False)
    MISTAKES_PATH: Path = field(init=False)
    RULES_PATH: Path = field(init=False)
    LESSONS_PATH: Path = field(init=False)
    REGRESSION_DIR: Path = field(init=False)
    SCOPE_PATH: Path = field(init=False)
    EGRESS_ALLOWLIST_PATH: Path = field(init=False)
    RULE_HISTORY_DIR: Path = field(init=False)

    def __post_init__(self) -> None:
        self.DATA_DIR = Path(self.DATA_DIR)
        self.PROMPTS_DIR = Path(self.PROMPTS_DIR)
        self.DB_PATH = self.DATA_DIR / "memory.db"
        self.AUDIT_LOG_PATH = self.DATA_DIR / "audit_log.jsonl"
        self.MISTAKES_PATH = self.DATA_DIR / "mistakes.jsonl"
        self.RULES_PATH = self.DATA_DIR / "learned_rules.json"
        self.LESSONS_PATH = self.DATA_DIR / "learned_lessons.json"
        self.REGRESSION_DIR = self.DATA_DIR / "regression_cases"
        self.SCOPE_PATH = self.DATA_DIR / "scope.json"
        self.EGRESS_ALLOWLIST_PATH = self.DATA_DIR / "egress_allowlist.json"
        self.RULE_HISTORY_DIR = self.DATA_DIR / "rule_history"

    def ensure_data_dirs(self) -> None:
        """Create required runtime directories and seed default policy files if absent."""
        self.DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.REGRESSION_DIR.mkdir(parents=True, exist_ok=True)
        self.RULE_HISTORY_DIR.mkdir(parents=True, exist_ok=True)

        if not self.SCOPE_PATH.exists():
            _atomic_write_json(self.SCOPE_PATH, DEFAULT_SCOPE_POLICY)

        if not self.EGRESS_ALLOWLIST_PATH.exists():
            _atomic_write_json(self.EGRESS_ALLOWLIST_PATH, DEFAULT_EGRESS_ALLOWLIST)


def _atomic_write_json(path: Path, data: Any) -> None:
    """Write JSON atomically via temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    payload = json.dumps(data, indent=2, sort_keys=False) + "\n"
    with tmp_path.open("w", encoding="utf-8") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, path)


def get_settings() -> Settings:
    """Create a fresh Settings instance from the current environment."""
    return Settings()
