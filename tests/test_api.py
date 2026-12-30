"""End-to-end HTTP + SSE API tests against a live Uvicorn server on a free loopback port."""

from __future__ import annotations

import json
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import uvicorn

from app.config import Settings
from app.main import create_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestFastApiEndpoints(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory()
        settings = Settings(DATA_DIR=Path(cls._tmp.name) / "data")
        app = create_app(settings=settings)
        cls.port = _find_free_port()
        cls.base = f"http://127.0.0.1:{cls.port}"

        config = uvicorn.Config(app, host="127.0.0.1", port=cls.port, log_level="error")
        cls.server = uvicorn.Server(config)
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()

        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"{cls.base}/api/health", timeout=1.0) as resp:
                    if resp.status == 200:
                        return
            except Exception:
                time.sleep(0.1)
        raise RuntimeError("Uvicorn test server failed to start in time")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.should_exit = True
        cls.thread.join(timeout=5.0)
        cls._tmp.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        body: dict | None = None,
    ) -> tuple[int, dict | str, dict[str, str]]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        req = urllib.request.Request(f"{self.base}{path}", data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10.0) as resp:
                raw = resp.read().decode("utf-8")
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                try:
                    return resp.status, json.loads(raw), hdrs
                except json.JSONDecodeError:
                    return resp.status, raw, hdrs
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            hdrs = {k.lower(): v for k, v in exc.headers.items()}
            try:
                return exc.code, json.loads(raw), hdrs
            except json.JSONDecodeError:
                return exc.code, raw, hdrs

    def test_health_and_security_headers(self) -> None:
        code, data, hdrs = self._req("GET", "/api/health")
        self.assertEqual(code, 200)
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["db_ok"])
        self.assertTrue(data["prompt_manifest_ok"])
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")

    def test_full_scan_export_sse_feedback_learning_audit_flow(self) -> None:
        # 1. Launch async scan
        code, created, _ = self._req(
            "POST",
            "/api/scans",
            {
                "target": "127.0.0.1",
                "mode": "local",
                "domains": ["os", "network", "app", "webapp"],
                "headers_text": "Content-Type: text/html\nAccess-Control-Allow-Origin: *\n",
                "config_text": "allow from 0.0.0.0/0 to any port 23\n",
            },
        )
        self.assertEqual(code, 201)
        run_id = created["run_id"]

        # 2. Poll until completed
        scan = None
        for _ in range(50):
            _, scan, _ = self._req("GET", f"/api/scans/{run_id}")
            if scan["status"] in {"COMPLETED", "DEGRADED_OFFLINE", "HALTED_BUDGET", "FAILED"}:
                break
            time.sleep(0.1)
        self.assertIsNotNone(scan)
        self.assertEqual(scan["status"], "COMPLETED")
        self.assertGreater(len(scan["findings"]), 0)

        # 3. SSE stream replays persisted events and closes cleanly
        with urllib.request.urlopen(f"{self.base}/api/scans/{run_id}/stream", timeout=5.0) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("text/event-stream", resp.headers.get("Content-Type", ""))
            sse_body = resp.read().decode("utf-8")
        self.assertIn("event: stage_start", sse_body)
        self.assertIn("event: scan_complete", sse_body)

        # 4. Export JSON & Markdown
        code, exported_json, _ = self._req("GET", f"/api/scans/{run_id}/export?format=json")
        self.assertEqual(code, 200)
        self.assertEqual(exported_json["run_id"], run_id)

        code, exported_md, _ = self._req("GET", f"/api/scans/{run_id}/export?format=markdown")
        self.assertEqual(code, 200)
        self.assertIn("# CyberGuard Multi-Agent AI", exported_md)

        # 5. Findings list & feedback
        code, fdata, _ = self._req("GET", f"/api/findings?scan_id={run_id}")
        self.assertEqual(code, 200)
        self.assertGreater(len(fdata["findings"]), 0)
        fid = fdata["findings"][0]["id"]

        code, fb_res, _ = self._req(
            "POST",
            f"/api/findings/{fid}/feedback",
            {"verdict": "false_positive", "note": "Synthetic test FP"},
        )
        self.assertEqual(code, 200)
        self.assertTrue(fb_res["mistake_logged"])

        # 6. Rules list & safety floor
        code, rdata, _ = self._req("GET", "/api/rules")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(rdata["rules"]), 9)
        code, _, _ = self._req("PATCH", "/api/rules/LOCAL_RISKY_PORT", {"enabled": False})
        self.assertEqual(code, 403)

        # 7. Learning summary, FTS5 episode search & regression replay
        code, lsum, _ = self._req("GET", "/api/learning/summary")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(lsum["total_episodes"], 1)

        code, eps, _ = self._req("GET", "/api/learning/episodes?q=127.0.0.1")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(eps["episodes"]), 1)

        code, replay, _ = self._req("POST", "/api/learning/replay")
        self.assertEqual(code, 200)
        self.assertEqual(replay["passed"], replay["total"])

        # 8. Audit verify, models, tokens revoke-all
        code, averify, _ = self._req("GET", "/api/audit/verify")
        self.assertEqual(code, 200)
        self.assertTrue(averify["valid"])

        code, mdata, _ = self._req("GET", "/api/models")
        self.assertEqual(code, 200)
        self.assertEqual(mdata["active_provider"], "offline")

        code, rev, _ = self._req("POST", "/api/tokens/revoke-all")
        self.assertEqual(code, 200)
        self.assertIn("revoked_count", rev)

        # 9. Root SPA served
        code, html, _ = self._req("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("CyberGuard", html)


if __name__ == "__main__":
    unittest.main()
