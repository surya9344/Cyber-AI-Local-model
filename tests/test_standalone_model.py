"""Unit tests for the pure-Python standalone offline cybersecurity model."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.engine.standalone_model import (
    StandaloneCyberModel,
    get_default_model_path,
    load_default_model,
    tokenize,
)
from app.engine.trainer import train_and_evaluate


def _sample_examples() -> list[dict[str, str]]:
    return [
        {
            "id": "os_1",
            "domain": "os",
            "label": "finding",
            "severity": "high",
            "category": "ssh_hardening",
            "text": "sshd_config has PermitRootLogin yes and PasswordAuthentication yes",
            "remediation": "Set PermitRootLogin no and PasswordAuthentication no in sshd_config.",
            "split": "train",
        },
        {
            "id": "os_2",
            "domain": "os",
            "label": "finding",
            "severity": "medium",
            "category": "file_permissions",
            "text": "World-writable script found in /usr/local/bin owned by root",
            "remediation": "Remove world-writable permission with chmod o-w on privileged scripts.",
            "split": "train",
        },
        {
            "id": "os_3",
            "domain": "os",
            "label": "benign",
            "severity": "info",
            "category": "ssh_hardening",
            "text": "sshd_config enforces PermitRootLogin no and key-only authentication",
            "remediation": "No action needed; SSH hardening baseline is satisfied.",
            "split": "train",
        },
        {
            "id": "net_1",
            "domain": "network",
            "label": "finding",
            "severity": "high",
            "category": "tls_config",
            "text": "Legacy TLS 1.0 and TLS 1.1 protocols are enabled on TCP port 443",
            "remediation": "Disable TLS 1.0 and 1.1 and allow only TLS 1.2 and TLS 1.3.",
            "split": "train",
        },
        {
            "id": "net_2",
            "domain": "network",
            "label": "benign",
            "severity": "info",
            "category": "tls_config",
            "text": "HTTPS service on port 443 enforces TLS 1.3 with strong AEAD ciphers",
            "remediation": "No action needed; TLS configuration meets baseline.",
            "split": "train",
        },
        {
            "id": "web_1",
            "domain": "webapp",
            "label": "finding",
            "severity": "medium",
            "category": "security_headers",
            "text": "Missing Content-Security-Policy and X-Frame-Options HTTP response headers",
            "remediation": "Add strict CSP and X-Frame-Options DENY response headers.",
            "split": "train",
        },
        {
            "id": "web_2",
            "domain": "webapp",
            "label": "benign",
            "severity": "info",
            "category": "security_headers",
            "text": "HTTP response includes strict Content-Security-Policy and X-Frame-Options DENY",
            "remediation": "No action needed; browser security headers are present.",
            "split": "train",
        },
        {
            "id": "app_1",
            "domain": "appsec",
            "label": "finding",
            "severity": "critical",
            "category": "hardcoded_secret",
            "text": "Hardcoded API secret token committed directly in application config file",
            "remediation": "Move secrets to a vault or environment variables and rotate the token.",
            "split": "train",
        },
        {
            "id": "eval_os_1",
            "domain": "os",
            "label": "finding",
            "severity": "high",
            "category": "ssh_hardening",
            "text": "Production host SSH allows PermitRootLogin yes with password login enabled",
            "remediation": "Disable PermitRootLogin and PasswordAuthentication in sshd_config.",
            "split": "eval",
        },
        {
            "id": "eval_net_1",
            "domain": "network",
            "label": "benign",
            "severity": "info",
            "category": "tls_config",
            "text": "TLS 1.3 enabled with modern AEAD ciphers on port 443",
            "remediation": "No action needed.",
            "split": "eval",
        },
    ]


class TestStandaloneCyberModel(unittest.TestCase):
    def test_tokenize_preserves_polarity_and_generates_bigrams(self) -> None:
        tokens = tokenize("PermitRootLogin no in sshd_config")
        self.assertIn("permitrootlogin", tokens)
        self.assertIn("no", tokens)
        self.assertIn("sshd_config", tokens)
        self.assertIn("sshd", tokens)
        self.assertIn("config", tokens)
        self.assertIn("permitrootlogin__no", tokens)

    def test_invalid_alpha_raises(self) -> None:
        with self.assertRaises(ValueError):
            StandaloneCyberModel(alpha=0.0)
        with self.assertRaises(ValueError):
            StandaloneCyberModel(alpha=-1.5)

    def test_unfitted_predict_returns_safe_defaults(self) -> None:
        model = StandaloneCyberModel()
        pred = model.predict("missing CSP header")
        self.assertEqual(pred["domain"], "unknown")
        self.assertEqual(pred["label"], "benign")
        self.assertEqual(pred["severity"], "info")
        self.assertEqual(pred["similar_cases"], [])
        self.assertEqual(pred["domain_confidence"], 0.0)

    def test_fit_predict_schema_and_similar_cases(self) -> None:
        model = StandaloneCyberModel(alpha=1.0)
        stats = model.fit(_sample_examples())
        self.assertEqual(stats["total_examples"], 10)
        self.assertEqual(stats["version"], StandaloneCyberModel.VERSION)

        pred = model.predict("TLS 1.0 and TLS 1.1 enabled on port 443")
        expected_keys = {
            "domain",
            "domain_confidence",
            "label",
            "label_confidence",
            "severity",
            "severity_confidence",
            "category",
            "remediation",
            "similar_cases",
        }
        self.assertEqual(set(pred.keys()), expected_keys)
        self.assertEqual(pred["domain"], "network")
        self.assertEqual(pred["label"], "finding")
        self.assertGreaterEqual(pred["domain_confidence"], 0.0)
        self.assertLessEqual(pred["domain_confidence"], 1.0)
        self.assertLessEqual(len(pred["similar_cases"]), 3)
        self.assertGreaterEqual(len(pred["similar_cases"]), 1)
        top_case = pred["similar_cases"][0]
        self.assertEqual(
            set(top_case.keys()),
            {"id", "domain", "severity", "score", "category", "remediation"},
        )
        self.assertEqual(top_case["id"], "net_1")
        self.assertTrue(pred["remediation"])

    def test_incremental_learn_example(self) -> None:
        model = StandaloneCyberModel()
        model.fit(_sample_examples()[:4])
        before = model.stats()["learned_count"]
        before_finding_sev_total = sum(model.stats()["finding_severities"].values())
        model.learn_example(
            text="Docker daemon socket exposed unauthenticated on tcp port 2375",
            domain="os",
            label="finding",
            severity="critical",
            category="container_security",
            remediation="Bind Docker daemon to a local Unix socket with restricted permissions.",
        )
        model.learn_example(
            text="Docker daemon bound to rootless Unix socket with mutual TLS verified",
            domain="os",
            label="benign",
            severity="info",
            category="container_security",
            remediation="No action needed; container daemon posture is hardened.",
        )
        after_stats = model.stats()
        self.assertEqual(after_stats["learned_count"], before + 2)
        self.assertEqual(after_stats["total_examples"], 6)
        self.assertEqual(sum(after_stats["finding_severities"].values()), before_finding_sev_total + 1)
        self.assertNotIn("info", after_stats["finding_severities"])

        pred = model.predict("unauthenticated Docker daemon socket exposed on port 2375")
        self.assertEqual(pred["domain"], "os")
        self.assertEqual(pred["category"], "container_security")
        self.assertIn("Unix socket", pred["remediation"])

    def test_label_conditioned_severity_prediction(self) -> None:
        model = StandaloneCyberModel(alpha=1.0)
        model.fit(_sample_examples())
        self.assertNotIn("info", model.stats()["finding_severities"])

        benign_pred = model.predict("HTTPS service on port 443 enforces TLS 1.3 with strong AEAD ciphers")
        self.assertEqual(benign_pred["label"], "benign")
        self.assertEqual(benign_pred["severity"], "info")
        self.assertEqual(benign_pred["severity_confidence"], benign_pred["label_confidence"])

        finding_pred = model.predict("Hardcoded API secret token committed directly in application config file")
        self.assertEqual(finding_pred["label"], "finding")
        self.assertEqual(finding_pred["severity"], "critical")
        self.assertNotEqual(finding_pred["severity"], "info")

    def test_v1_json_backward_compatibility(self) -> None:
        model = StandaloneCyberModel(alpha=1.0)
        model.fit(_sample_examples())

        with tempfile.TemporaryDirectory() as tmpdir:
            v1_path = Path(tmpdir) / "v1_model.json"
            model.save(v1_path)
            payload = json.loads(v1_path.read_text(encoding="utf-8"))
            payload["version"] = "1.0.0"
            payload["heads"].pop("finding_severity", None)
            v1_path.write_text(json.dumps(payload), encoding="utf-8")

            loaded = StandaloneCyberModel.load(v1_path)
            self.assertEqual(loaded.stats()["finding_severities"], {})

            finding_pred = loaded.predict("Legacy TLS 1.0 and TLS 1.1 enabled on TCP port 443")
            self.assertEqual(finding_pred["label"], "finding")
            self.assertIn(finding_pred["severity"], {"critical", "high", "medium", "low", "info"})

            benign_pred = loaded.predict("HTTPS service on port 443 enforces TLS 1.3 with strong AEAD ciphers")
            self.assertEqual(benign_pred["label"], "benign")
            self.assertEqual(benign_pred["severity"], "info")
            self.assertEqual(benign_pred["severity_confidence"], benign_pred["label_confidence"])

    def test_save_and_load_pure_json_round_trip(self) -> None:
        model = StandaloneCyberModel(alpha=0.5)
        model.fit(_sample_examples())
        model.metadata = {"trained_on": "unit_test"}

        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "model.json"
            model.save(path)
            raw = path.read_text(encoding="utf-8")
            parsed = json.loads(raw)
            self.assertEqual(parsed["version"], "3.0.0")
            self.assertIn("finding_severity", parsed["heads"])
            self.assertEqual(parsed["metadata"]["trained_on"], "unit_test")

            loaded = StandaloneCyberModel.load(path)
            query = "Missing Content-Security-Policy header on login page"
            self.assertEqual(model.predict(query), loaded.predict(query))
            self.assertEqual(model.stats(), loaded.stats())

    def test_v2_json_backward_compatibility(self) -> None:
        model = StandaloneCyberModel(alpha=0.5)
        model.fit(_sample_examples())

        with tempfile.TemporaryDirectory() as tmpdir:
            v2_path = Path(tmpdir) / "v2_model.json"
            model.save(v2_path)
            payload = json.loads(v2_path.read_text(encoding="utf-8"))
            payload["version"] = "2.0.0"
            v2_path.write_text(json.dumps(payload), encoding="utf-8")

            loaded = StandaloneCyberModel.load(v2_path)
            query = "Legacy TLS 1.0 and TLS 1.1 enabled on TCP port 443"
            self.assertEqual(model.predict(query), loaded.predict(query))
            self.assertEqual(model.stats(), loaded.stats())

    def test_default_model_path_and_missing_load(self) -> None:
        default_path = get_default_model_path()
        self.assertTrue(default_path.as_posix().endswith("app/data/pretrained_model.json"))

        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "does_not_exist.json"
            with patch("app.engine.standalone_model.get_default_model_path", return_value=missing):
                self.assertIsNone(load_default_model())

    def test_trainer_train_and_evaluate(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            corpus_path = Path(tmpdir) / "corpus.json"
            output_path = Path(tmpdir) / "pretrained.json"
            corpus_path.write_text(
                json.dumps({"version": "1.0.0", "examples": _sample_examples()}),
                encoding="utf-8",
            )
            metrics = train_and_evaluate(corpus_path=corpus_path, output_path=output_path)

            self.assertEqual(metrics["train_count"], 8)
            self.assertEqual(metrics["eval_count"], 2)
            self.assertEqual(metrics["trained_on"], "train_split_only")
            for key in (
                "domain_accuracy",
                "label_accuracy",
                "finding_precision",
                "finding_recall",
                "finding_f1",
                "severity_accuracy",
            ):
                self.assertIn(key, metrics)
                self.assertGreaterEqual(metrics[key], 0.0)
                self.assertLessEqual(metrics[key], 1.0)
            self.assertIn("os", metrics["per_domain_metrics"])
            self.assertIn("network", metrics["per_domain_metrics"])
            self.assertTrue(output_path.is_file())

            loaded = StandaloneCyberModel.load(output_path)
            self.assertEqual(loaded.metadata["eval_count"], 2)

    def test_no_unsafe_primitives_in_model_or_trainer(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        forbidden = ("pickle", "eval(", "exec(", "shell=True", "trust_remote_code")
        for rel in ("app/engine/standalone_model.py", "app/engine/trainer.py"):
            source = (repo_root / rel).read_text(encoding="utf-8")
            for token in forbidden:
                # Ignore docstrings mentioning "no pickle" / "no eval/exec"
                code_lines = [
                    line
                    for line in source.splitlines()
                    if not line.lstrip().startswith(("#", '"', "'"))
                    and "no ``pickle``" not in line
                    and "no pickle" not in line.lower()
                    and "no ``eval``" not in line
                ]
                self.assertNotIn(token, "\n".join(code_lines), f"Found {token!r} in {rel}")


if __name__ == "__main__":
    unittest.main()
