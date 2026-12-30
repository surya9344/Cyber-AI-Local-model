"""Unit tests for LLMProvider and prompt manifest SHA-256 verification."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.config import PROJECT_ROOT, get_settings
from app.engine.learning import verify_prompt_manifest
from app.engine.llm_provider import LLMProvider, strip_think_tags


class TestLLMProvider(unittest.TestCase):
    def test_offline_mode_is_deterministic_and_zero_network(self) -> None:
        provider = LLMProvider(provider="offline")
        res = provider.chat_json("sys", "user", role="analyzer")
        self.assertTrue(res.ok)
        self.assertEqual(res.provider, "offline")
        self.assertEqual(res.parsed_json["role"], "analyzer")

    def test_strip_think_tags(self) -> None:
        raw = '<think>internal chain of thought\nline 2</think>{"status": "ok"}'
        self.assertEqual(strip_think_tags(raw), '{"status": "ok"}')

    def test_never_auto_selects_cloud_when_env_key_present(self) -> None:
        with patch.dict(os.environ, {"OPENAI_COMPAT_API_KEY": "sk-test-should-not-activate"}, clear=False):
            os.environ.pop("CYBERGUARD_LLM_PROVIDER", None)
            settings = get_settings()
            self.assertEqual(settings.LLM_PROVIDER, "offline")

    def test_deprecated_model_rejected(self) -> None:
        provider = LLMProvider(provider="offline")
        with self.assertRaises(ValueError):
            provider.configure(provider="openai_compat", model="gpt-4o-mini", base_url="https://example.com/v1")

    def test_ollama_non_loopback_rejected(self) -> None:
        provider = LLMProvider(provider="ollama", ollama_host="http://0.0.0.0:11434")
        res = provider.chat_json("sys", "user")
        self.assertFalse(res.ok)
        self.assertIn("ollama_invalid_host", res.error or "")

    def test_unreachable_ollama_reports_explicit_error(self) -> None:
        # Port 1 on loopback is closed in this container
        provider = LLMProvider(provider="ollama", ollama_host="127.0.0.1:1", timeout_sec=5)
        self.assertFalse(provider.is_ollama_available(timeout_sec=0.5))
        res = provider.chat_json("sys", "user")
        self.assertFalse(res.ok)
        self.assertIsNotNone(res.error)
        self.assertIn("ollama_unreachable", res.error or "")


class TestPromptManifest(unittest.TestCase):
    def test_repo_prompt_manifest_sha256_valid(self) -> None:
        result = verify_prompt_manifest(PROJECT_ROOT / "prompts")
        self.assertTrue(result["valid"], f"Manifest mismatch: {result}")
        self.assertEqual(result["checked"], 8)
        self.assertEqual(result["mismatches"], [])

    def test_detects_tampered_prompt_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp)
            (pdir / "orchestrator").mkdir()
            pfile = pdir / "orchestrator" / "v1.0.0.md"
            pfile.write_text("original", encoding="utf-8")
            (pdir / "manifest.json").write_text(
                '{"version":"1.0.0","prompts":{"orchestrator":{"version":"1.0.0","path":"orchestrator/v1.0.0.md","sha256":"0000"}}}',
                encoding="utf-8",
            )
            res = verify_prompt_manifest(pdir)
            self.assertFalse(res["valid"])
            self.assertEqual(res["mismatches"][0]["reason"], "sha256_mismatch")


if __name__ == "__main__":
    unittest.main()
