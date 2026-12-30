"""Thread-safe append-only SHA-256 hash-chained audit log."""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from pathlib import Path
from typing import Any

from app.schemas import utc_now_iso

GENESIS_HASH = "GENESIS"

_SECRET_KEY_RE = re.compile(
    r"(api[_-]?key|secret|token|password|passwd|authorization|cookie|private[_-]?key)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_KEYVAL_SECRET_RE = re.compile(
    r"((?:api[_-]?key|token|password|secret)\s*[:=]\s*['\"]?)([^'\"\s,;}{]+)",
    re.IGNORECASE,
)
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GH_TOKEN_RE = re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")
_SK_TOKEN_RE = re.compile(r"\bsk-[A-Za-z0-9\-_]{16,}\b")


def redact_secrets(value: Any) -> Any:
    """Recursively redact likely secrets, tokens, and API keys from audit payloads."""
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if _SECRET_KEY_RE.search(str(k)) and isinstance(v, str) and v not in {"", "none"}:
                if len(v) > 8 and k.lower() in {"token_id"}:
                    cleaned[k] = f"{v[:6]}...{v[-2:]}"
                else:
                    cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_secrets(v)
        return cleaned
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    if isinstance(value, str):
        text = _BEARER_RE.sub(r"\1[REDACTED]", value)
        text = _KEYVAL_SECRET_RE.sub(r"\1[REDACTED]", text)
        text = _AWS_KEY_RE.sub("[REDACTED_AWS_KEY]", text)
        text = _GH_TOKEN_RE.sub("[REDACTED_GH_TOKEN]", text)
        text = _SK_TOKEN_RE.sub("[REDACTED_API_KEY]", text)
        return text
    return value


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_entry_hash(prev_hash: str, entry_body: dict[str, Any]) -> str:
    digest_input = f"{prev_hash}:{_canonical_json(entry_body)}".encode()
    return hashlib.sha256(digest_input).hexdigest()


class AuditLog:
    """Append-only JSONL audit log protected by a SHA-256 hash chain."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_hash = self._load_last_hash()

    def _load_last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS_HASH
        last_line = ""
        try:
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if stripped:
                        last_line = stripped
        except OSError:
            return GENESIS_HASH
        if not last_line:
            return GENESIS_HASH
        try:
            parsed = json.loads(last_line)
            return str(parsed.get("entry_hash", GENESIS_HASH))
        except json.JSONDecodeError:
            return GENESIS_HASH

    def append(
        self,
        event: str,
        payload: dict[str, Any] | None = None,
        *,
        actor: str = "system",
        severity: str = "INFO",
    ) -> dict[str, Any]:
        """Append a redacted, hash-chained audit record and fsync to disk."""
        with self._lock:
            body: dict[str, Any] = {
                "timestamp": utc_now_iso(),
                "event": event,
                "actor": actor,
                "severity": severity.upper(),
                "payload": redact_secrets(payload or {}),
                "prev_hash": self._last_hash,
            }
            entry_hash = _compute_entry_hash(self._last_hash, body)
            record = {**body, "entry_hash": entry_hash}
            line = _canonical_json(record) + "\n"
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())
            self._last_hash = entry_hash
            return record

    def read_recent(self, limit: int = 100) -> list[dict[str, Any]]:
        """Read the most recent audit entries (newest first)."""
        capped = max(1, min(limit, 1000))
        if not self.path.exists():
            return []
        entries: list[dict[str, Any]] = []
        with self._lock:
            with self.path.open("r", encoding="utf-8") as fh:
                for raw in fh:
                    stripped = raw.strip()
                    if not stripped:
                        continue
                    try:
                        entries.append(json.loads(stripped))
                    except json.JSONDecodeError:
                        entries.append({"event": "corrupt_line", "raw": stripped[:200]})
        entries.reverse()
        return entries[:capped]

    def verify_chain(self) -> dict[str, Any]:
        """Recompute SHA-256 chain from GENESIS and detect any tampering."""
        if not self.path.exists():
            return {
                "valid": True,
                "total_entries": 0,
                "broken_at_index": None,
                "error": None,
            }
        expected_prev = GENESIS_HASH
        total = 0
        with self._lock:
            with self.path.open("r", encoding="utf-8") as fh:
                for idx, raw in enumerate(fh):
                    stripped = raw.strip()
                    if not stripped:
                        continue
                    try:
                        record = json.loads(stripped)
                    except json.JSONDecodeError as exc:
                        return {
                            "valid": False,
                            "total_entries": total,
                            "broken_at_index": idx,
                            "error": f"invalid_json: {exc}",
                        }
                    actual_prev = record.get("prev_hash")
                    actual_hash = record.get("entry_hash")
                    if actual_prev != expected_prev:
                        return {
                            "valid": False,
                            "total_entries": total + 1,
                            "broken_at_index": idx,
                            "error": "prev_hash_mismatch",
                        }
                    body = {k: v for k, v in record.items() if k != "entry_hash"}
                    recomputed = _compute_entry_hash(expected_prev, body)
                    if actual_hash != recomputed:
                        return {
                            "valid": False,
                            "total_entries": total + 1,
                            "broken_at_index": idx,
                            "error": "entry_hash_mismatch",
                        }
                    expected_prev = actual_hash
                    total += 1
        return {
            "valid": True,
            "total_entries": total,
            "broken_at_index": None,
            "error": None,
        }
