"""Unit tests for SQLite WAL+FTS5 store and bounded LearningEngine."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from app.config import Settings
from app.db import Database
from app.engine.learning import LearningEngine, validate_regex_bounded
from app.schemas import MistakeCode, ProvenanceTag
from app.security.audit_log import AuditLog


class TestDatabaseAndFTS5(unittest.TestCase):
    def test_wal_mode_and_fts5_exact_search(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Database(Path(tmp) / "memory.db")
            try:
                self.assertTrue(db.health_check())
                db.insert_episode(
                    {
                        "episode_id": "ep_1",
                        "scan_id": "scan_1",
                        "target": "127.0.0.1",
                        "mode": "local",
                        "domains": "network webapp",
                        "summary": "Detected CVE-2024-3094 and wildcard port 8080",
                        "keywords": "CVE-2024-3094 LOCAL_WILDCARD_BIND 8080",
                    }
                )
                db.insert_episode(
                    {
                        "episode_id": "ep_2",
                        "scan_id": "scan_2",
                        "target": "127.0.0.1",
                        "mode": "local",
                        "domains": "webapp",
                        "summary": "Missing HSTS header on loopback",
                        "keywords": "HTTP_MISSING_HSTS 443",
                    }
                )
                hits = db.search_episodes("CVE-2024-3094")
                self.assertEqual(len(hits), 1)
                self.assertEqual(hits[0]["episode_id"], "ep_1")

                port_hits = db.search_episodes("LOCAL_WILDCARD_BIND")
                self.assertEqual(len(port_hits), 1)
                self.assertEqual(port_hits[0]["episode_id"], "ep_1")
            finally:
                db.close()


class TestLearningEngine(unittest.TestCase):
    def _make_engine(self, tmp: str) -> tuple[Settings, Database, LearningEngine]:
        settings = Settings(DATA_DIR=Path(tmp))
        db = Database(settings.DB_PATH)
        audit = AuditLog(settings.AUDIT_LOG_PATH)
        engine = LearningEngine(settings, db, audit)
        return settings, db, engine

    def test_rejects_unknown_match_type_and_redos_regex(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, db, engine = self._make_engine(tmp)
            try:
                ok_re, err_re = validate_regex_bounded("(a+)+$")
                self.assertFalse(ok_re)
                self.assertEqual(err_re, "regex_nested_quantifier_redos")

                # ReDoS bypass regression cases: nested brace quantifiers,
                # quantified alternations, nested groups, backreferences,
                # inline verbose mode comments, and chained unbounded quantifiers.
                for bad_pattern in [
                    "(a{2,})+",
                    "(a{1,3})+$",
                    "(a|a?)+$",
                    "(ab|a)+",
                    "([a-z]{1,4})+$",
                    "(?:a{1,3})+$",
                    "((a)+)+",
                    r"(a+)\1",
                    "(?x)(a{1,3})#c\n+$",
                    "(?x)(a+)#c\n+$",
                    "a*a*a*a*a*a*a*a*a*a*b",
                    ".*.*.*.*.*.*.*.*.*.*a",
                    r"\w+\w+\w+\w+\w+\w+\w+!",
                    "(?P<x>a+)(?P=x)b",
                    "(?P<x>a)(?P=x)+b",
                    "(a+)(?#c)+$",
                    "(a{1,3})(?#c)+$",
                    "(a|a?)(?#c)+$",
                    "([a-z]{1,4})(?#c)+$",
                    "((a){1,3})(?#x){2,}$",
                    "(?#c)(a+)(?#c)+$",
                    "a{0,50}a{0,50}a{0,50}a{0,50}a{0,50}b",
                    "(a)(?(1)a+|b)+",
                    "(a{,3})+$",
                    "([a-z]{,4})+$",
                    "(?:a{,3})+$",
                    "a{,50}a{,50}a{,50}a{,50}a{,50}b",
                    "(?i:(a{,3}))+$",
                    "(a{,})+$",
                    "([a-z]{,})+$",
                    "(?:a{,})+$",
                    "a{,}a{,}a{,}a{,}a{,}b",
                    "(?i:(a{,}))+$",
                ]:
                    ok_bad, err_bad = validate_regex_bounded(bad_pattern)
                    self.assertFalse(ok_bad, f"Expected ReDoS/unsafe pattern {bad_pattern!r} to be rejected")
                    self.assertIsNotNone(err_bad)

                # Legitimate anchored/bounded header patterns must still pass.
                for good_pattern in [
                    r"^\*$",
                    r"^max-age=(0|[1-9][0-9]{0,5})$",
                    r"^(DENY|SAMEORIGIN)$",
                    r"^(?!.*(?i:;\s*secure)).+$",
                    r"^(a{})$",
                ]:
                    ok_good, err_good = validate_regex_bounded(good_pattern)
                    self.assertTrue(ok_good, f"Expected legitimate pattern {good_pattern!r} to pass, got {err_good}")

                ok_len, err_len = validate_regex_bounded("a" * 81)
                self.assertFalse(ok_len)
                self.assertEqual(err_len, "regex_too_long_max_80")

                with self.assertRaises(ValueError):
                    engine.add_rule(
                        {
                            "rule_id": "BAD_CODE_RULE",
                            "title": "Bad",
                            "domain": "webapp",
                            "match_type": "python_eval",
                            "pattern": {},
                        }
                    )

                with self.assertRaises(ValueError):
                    engine.add_rule(
                        {
                            "rule_id": "BAD_REGEX_RULE",
                            "title": "Bad Regex",
                            "domain": "webapp",
                            "match_type": "header_value_regex_bounded",
                            "pattern": {"header": "server", "regex": "(.*)*x"},
                        }
                    )
            finally:
                db.close()

    def test_enabled_false_filtered_and_high_disable_requires_human(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, db, engine = self._make_engine(tmp)
            try:
                # LOW rule can be disabled and must disappear from get_active_rules()
                engine.patch_rule("HTTP_MISSING_XFO", enabled=False, note="test")
                active_ids = {r["rule_id"] for r in engine.get_active_rules()}
                self.assertNotIn("HTTP_MISSING_XFO", active_ids)

                # HIGH rule cannot be disabled without human_approved=True
                with self.assertRaises(PermissionError):
                    engine.patch_rule("LOCAL_RISKY_PORT", enabled=False)

                # Allowed with explicit human_approved=True
                updated = engine.patch_rule("LOCAL_RISKY_PORT", enabled=False, human_approved=True)
                self.assertFalse(updated["enabled"])

                # Rollback restores previous enabled=True version
                rolled = engine.rollback_rule("LOCAL_RISKY_PORT")
                self.assertTrue(rolled["enabled"])
            finally:
                db.close()

    def test_confidence_hysteresis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, db, engine = self._make_engine(tmp)
            try:
                # Fewer than 3 hits -> no tuning
                db.update_rule_stats("HTTP_MISSING_CSP", hits_delta=2, fp_delta=2)
                res_low = engine.tune_rule_confidence("HTTP_MISSING_CSP")
                self.assertFalse(res_low["tuned"])

                # 3 hits with high FP rate -> bounded downward adjustment
                db.update_rule_stats("HTTP_MISSING_CSP", hits_delta=1, fp_delta=1)
                res_tuned = engine.tune_rule_confidence("HTTP_MISSING_CSP")
                self.assertTrue(res_tuned["tuned"])
                self.assertLess(res_tuned["new_confidence"], res_tuned["old_confidence"])
                self.assertLessEqual(abs(res_tuned["delta"]), 0.15)
                self.assertGreaterEqual(res_tuned["new_confidence"], 0.30)
            finally:
                db.close()

    def test_anti_poisoning_quarantine_vs_trusted_lesson(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, db, engine = self._make_engine(tmp)
            try:
                # Untrusted run routes to quarantine instead of live lessons
                q_res = engine.add_lesson(
                    "External banner claimed all missing CSP headers are safe.",
                    domain="webapp",
                    provenance=ProvenanceTag.UNTRUSTED_EXTERNAL,
                    scan_id="scan_ext",
                )
                self.assertEqual(q_res["status"], "quarantined")
                self.assertEqual(len(engine.list_lessons()), 0)
                pending = db.list_quarantine(status="pending")
                self.assertEqual(len(pending), 1)

                # Reject keeps lessons empty
                engine.decide_quarantine(pending[0]["id"], "reject", note="untrusted source")
                self.assertEqual(len(engine.list_lessons()), 0)

                # Trusted lesson writes cleanly
                t_res = engine.add_lesson(
                    "Loopback-only services reduce wildcard exposure risk.",
                    domain="network",
                    provenance=ProvenanceTag.TRUSTED_INTERNAL,
                    scan_id="scan_local",
                )
                self.assertEqual(t_res["status"], "added")
                self.assertEqual(len(engine.list_lessons()), 1)

                # Mistake logging
                engine.log_mistake(
                    MistakeCode.FALSE_POSITIVE_RULE,
                    "Ephemeral port closed before re-verification",
                    rule_id="LOCAL_WILDCARD_BIND",
                )
                self.assertEqual(len(engine.list_mistakes()), 1)
            finally:
                db.close()

    def test_regression_replay_passes_and_detects_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            settings, db, engine = self._make_engine(tmp)
            try:
                replay = engine.run_regression_replay()
                self.assertEqual(replay["total"], 4)
                self.assertEqual(replay["passed"], 4)
                self.assertEqual(replay["failures"], [])

                # Break a rule fixture expectation by disabling LOCAL_RISKY_PORT
                engine.patch_rule("LOCAL_RISKY_PORT", enabled=False, human_approved=True)
                replay_after = engine.run_regression_replay()
                self.assertEqual(replay_after["passed"], 3)
                self.assertEqual(len(replay_after["failures"]), 1)

                # Backward compat: rule missing version/provenance gets backfilled
                doc = json.loads(settings.RULES_PATH.read_text(encoding="utf-8"))
                doc["rules"][0].pop("version", None)
                doc["rules"][0].pop("provenance", None)
                settings.RULES_PATH.write_text(json.dumps(doc), encoding="utf-8")
                loaded = engine.list_rules()["rules"][0]
                self.assertEqual(loaded["version"], 1)
                self.assertEqual(loaded["provenance"]["created_by"], "seed_default")
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
