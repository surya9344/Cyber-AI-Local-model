"""Pluggable local-first LLM provider (offline default, loopback Ollama, opt-in OpenAI-compatible)."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

_THINK_TAG_RE = re.compile(r"<think>.*?</think>", re.IGNORECASE | re.DOTALL)
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_DEPRECATED_MODELS = {"gpt-4o-mini", "gpt-4o", "gpt-4.1", "gpt-4.1-mini"}


def strip_think_tags(text: str) -> str:
    """Remove <think>...</think> reasoning blocks emitted by local reasoning models."""
    if not text:
        return ""
    return _THINK_TAG_RE.sub("", text).strip()


def _normalize_ollama_url(host: str) -> str:
    raw = (host or "127.0.0.1:11434").strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"http://{raw}"
    parsed = urlparse(raw)
    hostname = (parsed.hostname or "").lower()
    if hostname not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Ollama host must be loopback-only (127.0.0.1/localhost/::1), got: {hostname!r}"
        )
    return raw.rstrip("/")


def _extract_json(text: str) -> tuple[dict[str, Any] | None, str | None]:
    cleaned = strip_think_tags(text)
    if not cleaned:
        return None, "empty_response"
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed, None
        return {"result": parsed}, None
    except json.JSONDecodeError:
        # Try stripping markdown code fences if present
        match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
        if match:
            try:
                parsed = json.loads(match.group(1))
                if isinstance(parsed, dict):
                    return parsed, None
            except json.JSONDecodeError as exc:
                return None, f"json_parse_error: {exc}"
        return None, "json_parse_error: response was not valid JSON"


@dataclass
class LLMResponse:
    """Structured LLM invocation result with explicit error reporting."""

    ok: bool
    provider: str
    model: str
    content: str = ""
    parsed_json: dict[str, Any] | None = None
    error: str | None = None
    latency_ms: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)


class LLMProvider:
    """Offline-first LLM adapter supporting deterministic offline, Ollama, and opt-in OpenAI-compat."""

    def __init__(
        self,
        *,
        provider: str = "offline",
        ollama_host: str = "127.0.0.1:11434",
        ollama_model: str = "qwen3:8b",
        timeout_sec: int = 90,
        openai_base_url: str = "",
        openai_model: str = "",
        openai_api_key: str = "",
    ) -> None:
        # Never auto-select cloud just because OPENAI_COMPAT_API_KEY is set in env
        norm_provider = (provider or "offline").strip().lower()
        if norm_provider not in {"offline", "ollama", "openai_compat"}:
            norm_provider = "offline"
        self.provider = norm_provider
        self.ollama_host = ollama_host
        self.ollama_model = ollama_model
        self.timeout_sec = max(5, min(int(timeout_sec), 300))
        self.openai_base_url = openai_base_url.rstrip("/")
        self.openai_model = openai_model
        self.openai_api_key = openai_api_key
        self._standalone_model: Any | None = None
        self._standalone_model_attempted: bool = False

    def _get_standalone_model(self) -> Any | None:
        """Lazily load the default pure-Python standalone model if available."""
        if not self._standalone_model_attempted:
            self._standalone_model_attempted = True
            try:
                from app.engine.standalone_model import load_default_model

                self._standalone_model = load_default_model()
            except Exception:
                self._standalone_model = None
        return self._standalone_model

    def classify_finding(self, text: str) -> dict[str, Any] | None:
        """Classify security finding text using the offline standalone model, if loaded."""
        if not (text or "").strip():
            return None
        model = self._get_standalone_model()
        if model is None:
            return None
        try:
            pred = model.predict(text)
            return pred if isinstance(pred, dict) else None
        except Exception:
            return None

    def configure(
        self,
        *,
        provider: str,
        model: str = "",
        base_url: str | None = None,
        timeout_sec: int | None = None,
    ) -> dict[str, Any]:
        norm = provider.strip().lower()
        if norm not in {"offline", "ollama", "openai_compat"}:
            raise ValueError(f"Unsupported provider: {provider!r}")
        if norm == "openai_compat" and model.strip().lower() in _DEPRECATED_MODELS:
            raise ValueError(
                f"Model {model!r} is deprecated and disallowed as a default; specify a current model."
            )
        if norm == "ollama" and base_url:
            _normalize_ollama_url(base_url)
            self.ollama_host = base_url
        if norm == "openai_compat" and base_url:
            self.openai_base_url = base_url.rstrip("/")
        self.provider = norm
        if model.strip():
            if norm == "ollama":
                self.ollama_model = model.strip()
            elif norm == "openai_compat":
                self.openai_model = model.strip()
        if timeout_sec is not None:
            self.timeout_sec = max(5, min(int(timeout_sec), 300))
        return self.status()

    def status(self) -> dict[str, Any]:
        standalone_loaded = False
        active_model = "deterministic-offline"
        if self.provider == "offline":
            model = self._get_standalone_model()
            standalone_loaded = model is not None
            if standalone_loaded:
                active_model = "standalone-cyber-model"
        elif self.provider == "ollama":
            active_model = self.ollama_model
        elif self.provider == "openai_compat":
            active_model = self.openai_model or "unconfigured"
        return {
            "active_provider": self.provider,
            "active_model": active_model,
            "standalone_model_loaded": standalone_loaded,
            "ollama_url": f"http://{self.ollama_host}"
            if not self.ollama_host.startswith(("http://", "https://"))
            else self.ollama_host,
            "timeout_sec": self.timeout_sec,
            "modes": ["offline", "ollama", "openai_compat"],
        }

    def is_ollama_available(self, timeout_sec: float = 1.0) -> bool:
        """Check whether loopback Ollama is reachable within a short timeout."""
        capped = max(0.2, min(float(timeout_sec), 1.5))
        try:
            base = _normalize_ollama_url(self.ollama_host)
            req = urllib.request.Request(f"{base}/api/tags", method="GET")
            with urllib.request.urlopen(req, timeout=capped) as resp:
                return getattr(resp, "status", 0) == 200
        except Exception:
            return False

    def list_ollama_models(self, timeout_sec: float = 1.5) -> list[str]:
        """List locally pulled Ollama models (returns [] if unavailable)."""
        capped = max(0.2, min(float(timeout_sec), 1.5))
        try:
            base = _normalize_ollama_url(self.ollama_host)
            req = urllib.request.Request(f"{base}/api/tags", method="GET")
            with urllib.request.urlopen(req, timeout=capped) as resp:
                if getattr(resp, "status", 0) != 200:
                    return []
                data = json.loads(resp.read().decode("utf-8"))
                return [
                    str(m.get("name"))
                    for m in data.get("models", [])
                    if isinstance(m, dict) and m.get("name")
                ]
        except Exception:
            return []

    def show_ollama_model(self, model: str | None = None, timeout_sec: float = 3.0) -> dict[str, Any]:
        """Query Ollama /api/show for model capability metadata."""
        target_model = model or self.ollama_model
        try:
            base = _normalize_ollama_url(self.ollama_host)
            payload = json.dumps({"name": target_model}).encode("utf-8")
            req = urllib.request.Request(
                f"{base}/api/show",
                data=payload,
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return {"ok": True, "model": target_model, "details": data.get("details", {}), "capabilities": data.get("capabilities", [])}
        except Exception as exc:
            return {"ok": False, "model": target_model, "error": f"ollama_show_failed: {exc}"}

    def chat_json(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        role: str = "assistant",
        fallback_payload: dict[str, Any] | None = None,
    ) -> LLMResponse:
        """Invoke the configured provider expecting a structured JSON object."""
        start = time.monotonic()
        if self.provider == "offline":
            prediction = self.classify_finding(user_prompt)
            active_model = "standalone-cyber-model" if prediction is not None else "deterministic-offline"
            metadata: dict[str, Any] = {}
            if prediction is not None:
                metadata["standalone_prediction"] = prediction
            if fallback_payload is not None:
                payload = dict(fallback_payload)
            elif prediction is not None:
                domain = prediction.get("domain", "unknown")
                dom_conf = float(prediction.get("domain_confidence", 0.0) or 0.0)
                severity = prediction.get("severity", "info")
                sev_conf = float(prediction.get("severity_confidence", 0.0) or 0.0)
                remediation = str(prediction.get("remediation") or "").strip()
                summary = (
                    f"Classified locally via standalone offline model "
                    f"(domain={domain} [{dom_conf:.2f}], severity={severity} [{sev_conf:.2f}])."
                )
                if remediation:
                    summary += f" Hint: {remediation}"
                payload = {
                    "mode": "offline",
                    "role": role,
                    "status": "standalone_model_ok",
                    "summary": summary,
                    "prediction": prediction,
                }
            else:
                payload = {
                    "mode": "offline",
                    "role": role,
                    "status": "deterministic_ok",
                    "summary": "Processed locally via deterministic offline engine (TIER_0_OFFLINE).",
                }
            return LLMResponse(
                ok=True,
                provider="offline",
                model=active_model,
                content=json.dumps(payload),
                parsed_json=payload,
                latency_ms=int((time.monotonic() - start) * 1000),
                metadata=metadata,
            )

        if self.provider == "ollama":
            return self._call_ollama(system_prompt, user_prompt, start)

        return self._call_openai_compat(system_prompt, user_prompt, start)

    def _call_ollama(self, system_prompt: str, user_prompt: str, start: float) -> LLMResponse:
        try:
            base = _normalize_ollama_url(self.ollama_host)
        except ValueError as exc:
            return LLMResponse(
                ok=False,
                provider="ollama",
                model=self.ollama_model,
                error=f"ollama_invalid_host: {exc}",
                latency_ms=int((time.monotonic() - start) * 1000),
            )

        body = json.dumps(
            {
                "model": self.ollama_model,
                "stream": False,
                "format": "json",
                "options": {"temperature": 0.0},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{base}/api/chat",
            data=body,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return LLMResponse(
                ok=False,
                provider="ollama",
                model=self.ollama_model,
                error=f"ollama_http_error: {exc.code} {exc.reason}",
                latency_ms=int((time.monotonic() - start) * 1000),
            )
        except Exception as exc:
            return LLMResponse(
                ok=False,
                provider="ollama",
                model=self.ollama_model,
                error=f"ollama_unreachable: {exc}",
                latency_ms=int((time.monotonic() - start) * 1000),
            )

        content = str((raw.get("message") or {}).get("content", ""))
        cleaned = strip_think_tags(content)
        parsed, parse_err = _extract_json(cleaned)
        if parse_err:
            return LLMResponse(
                ok=False,
                provider="ollama",
                model=self.ollama_model,
                content=cleaned,
                error=parse_err,
                latency_ms=int((time.monotonic() - start) * 1000),
            )
        return LLMResponse(
            ok=True,
            provider="ollama",
            model=self.ollama_model,
            content=cleaned,
            parsed_json=parsed,
            latency_ms=int((time.monotonic() - start) * 1000),
        )

    def _call_openai_compat(self, system_prompt: str, user_prompt: str, start: float) -> LLMResponse:
        if not self.openai_base_url or not self.openai_model:
            return LLMResponse(
                ok=False,
                provider="openai_compat",
                model=self.openai_model or "unconfigured",
                error="openai_compat_unconfigured: base_url and model are required",
                latency_ms=int((time.monotonic() - start) * 1000),
            )
        if self.openai_model.lower() in _DEPRECATED_MODELS:
            return LLMResponse(
                ok=False,
                provider="openai_compat",
                model=self.openai_model,
                error=f"openai_compat_deprecated_model: {self.openai_model}",
                latency_ms=int((time.monotonic() - start) * 1000),
            )
        url = f"{self.openai_base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self.openai_api_key:
            headers["Authorization"] = f"Bearer {self.openai_api_key}"
        body = json.dumps(
            {
                "model": self.openai_model,
                "temperature": 0.0,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")
        req = urllib.request.Request(url, data=body, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return LLMResponse(
                ok=False,
                provider="openai_compat",
                model=self.openai_model,
                error=f"openai_compat_http_error: {exc.code} {exc.reason}",
                latency_ms=int((time.monotonic() - start) * 1000),
            )
        except Exception as exc:
            return LLMResponse(
                ok=False,
                provider="openai_compat",
                model=self.openai_model,
                error=f"openai_compat_error: {exc}",
                latency_ms=int((time.monotonic() - start) * 1000),
            )

        choices = raw.get("choices") or []
        content = ""
        if choices and isinstance(choices[0], dict):
            content = str((choices[0].get("message") or {}).get("content", ""))
        cleaned = strip_think_tags(content)
        parsed, parse_err = _extract_json(cleaned)
        if parse_err:
            return LLMResponse(
                ok=False,
                provider="openai_compat",
                model=self.openai_model,
                content=cleaned,
                error=parse_err,
                latency_ms=int((time.monotonic() - start) * 1000),
            )
        return LLMResponse(
            ok=True,
            provider="openai_compat",
            model=self.openai_model,
            content=cleaned,
            parsed_json=parsed,
            latency_ms=int((time.monotonic() - start) * 1000),
        )
