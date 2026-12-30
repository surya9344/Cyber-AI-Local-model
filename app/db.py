"""Thread-safe SQLite 3 WAL-mode persistence layer with FTS5 episodic search."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from app.schemas import utc_now_iso

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    run_id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    domains_json TEXT NOT NULL,
    risk_score REAL NOT NULL DEFAULT 0.0,
    findings_count INTEGER NOT NULL DEFAULT 0,
    confirmed_count INTEGER NOT NULL DEFAULT 0,
    false_positive_count INTEGER NOT NULL DEFAULT 0,
    step_count INTEGER NOT NULL DEFAULT 0,
    max_steps INTEGER NOT NULL DEFAULT 12,
    provider TEXT NOT NULL DEFAULT 'offline',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '{}',
    remediation_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS episodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    episode_id TEXT UNIQUE NOT NULL,
    scan_id TEXT NOT NULL,
    target TEXT NOT NULL,
    mode TEXT NOT NULL,
    domains TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    keywords TEXT NOT NULL DEFAULT '',
    provenance TEXT NOT NULL DEFAULT 'TRUSTED_INTERNAL',
    findings_count INTEGER NOT NULL DEFAULT 0,
    mistakes_count INTEGER NOT NULL DEFAULT 0,
    prompt_version TEXT NOT NULL DEFAULT '1.0.0',
    latency_ms INTEGER NOT NULL DEFAULT 0,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS episodes_fts USING fts5(
    episode_id UNINDEXED,
    target,
    domains,
    summary,
    keywords,
    content='episodes',
    content_rowid='id',
    tokenize="unicode61 tokenchars '-_.:/'"
);

CREATE TRIGGER IF NOT EXISTS episodes_ai AFTER INSERT ON episodes BEGIN
    INSERT INTO episodes_fts(rowid, episode_id, target, domains, summary, keywords)
    VALUES (new.id, new.episode_id, new.target, new.domains, new.summary, new.keywords);
END;

CREATE TRIGGER IF NOT EXISTS episodes_ad AFTER DELETE ON episodes BEGIN
    INSERT INTO episodes_fts(episodes_fts, rowid, episode_id, target, domains, summary, keywords)
    VALUES ('delete', old.id, old.episode_id, old.target, old.domains, old.summary, old.keywords);
END;

CREATE TRIGGER IF NOT EXISTS episodes_au AFTER UPDATE ON episodes BEGIN
    INSERT INTO episodes_fts(episodes_fts, rowid, episode_id, target, domains, summary, keywords)
    VALUES ('delete', old.id, old.episode_id, old.target, old.domains, old.summary, old.keywords);
    INSERT INTO episodes_fts(rowid, episode_id, target, domains, summary, keywords)
    VALUES (new.id, new.episode_id, new.target, new.domains, new.summary, new.keywords);
END;

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    domain TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.75,
    description TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT '',
    remediation TEXT NOT NULL DEFAULT '',
    verdict TEXT NOT NULL DEFAULT 'pending',
    validation_method TEXT NOT NULL DEFAULT '',
    provenance TEXT NOT NULL DEFAULT 'TRUSTED_INTERNAL',
    framework_refs_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_rule_id ON findings(rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_domain ON findings(domain);

CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    verdict TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feedback_finding_id ON feedback(finding_id);
CREATE INDEX IF NOT EXISTS idx_feedback_rule_id ON feedback(rule_id);

CREATE TABLE IF NOT EXISTS rule_stats (
    rule_id TEXT PRIMARY KEY,
    hits INTEGER NOT NULL DEFAULT 0,
    confirmed INTEGER NOT NULL DEFAULT 0,
    false_positives INTEGER NOT NULL DEFAULT 0,
    accepted_risk INTEGER NOT NULL DEFAULT 0,
    confidence REAL NOT NULL DEFAULT 0.75,
    last_tuned_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS quarantine (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL DEFAULT '',
    item_type TEXT NOT NULL,
    source_trust TEXT NOT NULL,
    reason TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    decided_at TEXT,
    decision_note TEXT
);
CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine(status);

CREATE TABLE IF NOT EXISTS agent_events (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    agent TEXT NOT NULL,
    stage TEXT NOT NULL DEFAULT '',
    step INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    data_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_agent_events_scan_id ON agent_events(scan_id);

CREATE TABLE IF NOT EXISTS approvals (
    request_id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL DEFAULT '',
    agent TEXT NOT NULL,
    target_host TEXT NOT NULL,
    http_method TEXT NOT NULL,
    path_prefix TEXT NOT NULL,
    risk_tier TEXT NOT NULL,
    ttl_sec INTEGER NOT NULL,
    max_requests INTEGER NOT NULL,
    max_bytes INTEGER NOT NULL,
    reason_code TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    decided_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);
"""

_FTS_TOKEN_RE = re.compile(r'[\w\-_.:/]+')


def _safe_fts_query(raw_query: str) -> str:
    """Convert arbitrary user input into a safe FTS5 quoted-token MATCH query."""
    tokens = _FTS_TOKEN_RE.findall(raw_query.strip())
    if not tokens:
        return ""
    return " AND ".join('"' + tok.replace('"', '""') + '"' for tok in tokens)


class Database:
    """Thread-safe SQLite 3 store running in WAL mode with FTS5 indexing."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def health_check(self) -> bool:
        try:
            with self._lock:
                row = self._conn.execute("SELECT 1 AS ok").fetchone()
            return bool(row and row["ok"] == 1)
        except sqlite3.Error:
            return False

    # --- Scans ---

    def upsert_scan(self, scan: dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    run_id, target, mode, status, domains_json, risk_score,
                    findings_count, confirmed_count, false_positive_count,
                    step_count, max_steps, provider, duration_ms,
                    summary_json, remediation_json, created_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id) DO UPDATE SET
                    status=excluded.status,
                    risk_score=excluded.risk_score,
                    findings_count=excluded.findings_count,
                    confirmed_count=excluded.confirmed_count,
                    false_positive_count=excluded.false_positive_count,
                    step_count=excluded.step_count,
                    duration_ms=excluded.duration_ms,
                    summary_json=excluded.summary_json,
                    remediation_json=excluded.remediation_json,
                    completed_at=excluded.completed_at
                """,
                (
                    scan["run_id"],
                    scan["target"],
                    scan["mode"],
                    scan["status"],
                    json.dumps(scan.get("domains", [])),
                    float(scan.get("risk_score", 0.0)),
                    int(scan.get("findings_count", 0)),
                    int(scan.get("confirmed_count", 0)),
                    int(scan.get("false_positive_count", 0)),
                    int(scan.get("step_count", 0)),
                    int(scan.get("max_steps", 12)),
                    scan.get("provider", "offline"),
                    int(scan.get("duration_ms", 0)),
                    json.dumps(scan.get("summary", {})),
                    json.dumps(scan.get("remediation_plans", [])),
                    scan.get("created_at", utc_now_iso()),
                    scan.get("completed_at"),
                ),
            )

    def get_scan(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scans WHERE run_id = ?", (run_id,)
            ).fetchone()
        if not row:
            return None
        return self._decode_scan(row)

    def list_scans(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (max(1, min(limit, 500)),)
            ).fetchall()
        return [self._decode_scan(r) for r in rows]

    @staticmethod
    def _decode_scan(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "run_id": row["run_id"],
            "target": row["target"],
            "mode": row["mode"],
            "status": row["status"],
            "domains": json.loads(row["domains_json"]),
            "risk_score": row["risk_score"],
            "findings_count": row["findings_count"],
            "confirmed_count": row["confirmed_count"],
            "false_positive_count": row["false_positive_count"],
            "step_count": row["step_count"],
            "max_steps": row["max_steps"],
            "provider": row["provider"],
            "duration_ms": row["duration_ms"],
            "summary": json.loads(row["summary_json"]),
            "remediation_plans": json.loads(row["remediation_json"]),
            "created_at": row["created_at"],
            "completed_at": row["completed_at"],
        }

    # --- Episodes & FTS5 ---

    def insert_episode(self, episode: dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO episodes (
                    episode_id, scan_id, target, mode, domains, summary, keywords,
                    provenance, findings_count, mistakes_count, prompt_version,
                    latency_ms, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    episode["episode_id"],
                    episode.get("scan_id", ""),
                    episode.get("target", ""),
                    episode.get("mode", "local"),
                    episode.get("domains", ""),
                    episode.get("summary", ""),
                    episode.get("keywords", ""),
                    episode.get("provenance", "TRUSTED_INTERNAL"),
                    int(episode.get("findings_count", 0)),
                    int(episode.get("mistakes_count", 0)),
                    episode.get("prompt_version", "1.0.0"),
                    int(episode.get("latency_ms", 0)),
                    json.dumps(episode.get("payload", {})),
                    episode.get("created_at", utc_now_iso()),
                ),
            )

    def search_episodes(self, query: str = "", limit: int = 50) -> list[dict[str, Any]]:
        capped = max(1, min(limit, 500))
        with self._lock:
            if query and query.strip():
                fts_q = _safe_fts_query(query)
                if not fts_q:
                    return []
                rows = self._conn.execute(
                    """
                    SELECT e.*, bm25(episodes_fts) AS rank
                    FROM episodes_fts
                    JOIN episodes e ON e.id = episodes_fts.rowid
                    WHERE episodes_fts MATCH ?
                    ORDER BY rank
                    LIMIT ?
                    """,
                    (fts_q, capped),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM episodes ORDER BY id DESC LIMIT ?", (capped,)
                ).fetchall()
        return [
            {
                "episode_id": r["episode_id"],
                "scan_id": r["scan_id"],
                "target": r["target"],
                "mode": r["mode"],
                "domains": r["domains"],
                "summary": r["summary"],
                "keywords": r["keywords"],
                "provenance": r["provenance"],
                "findings_count": r["findings_count"],
                "mistakes_count": r["mistakes_count"],
                "prompt_version": r["prompt_version"],
                "latency_ms": r["latency_ms"],
                "payload": json.loads(r["payload_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    # --- Findings ---

    def insert_findings(self, findings: list[dict[str, Any]]) -> None:
        if not findings:
            return
        with self._tx() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO findings (
                    id, scan_id, rule_id, title, domain, severity, confidence,
                    description, evidence, location, remediation, verdict,
                    validation_method, provenance, framework_refs_json,
                    metadata_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        f["id"],
                        f.get("scan_id", ""),
                        f["rule_id"],
                        f["title"],
                        f["domain"],
                        f["severity"],
                        float(f.get("confidence", 0.75)),
                        f.get("description", ""),
                        f.get("evidence", ""),
                        f.get("location", ""),
                        f.get("remediation", ""),
                        f.get("verdict", "pending"),
                        f.get("validation_method", ""),
                        f.get("provenance", "TRUSTED_INTERNAL"),
                        json.dumps(f.get("framework_refs", [])),
                        json.dumps(f.get("metadata", {})),
                        f.get("created_at", utc_now_iso()),
                    )
                    for f in findings
                ],
            )

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
        return self._decode_finding(row) if row else None

    def list_findings(
        self,
        scan_id: str | None = None,
        domain: str | None = None,
        severity: str | None = None,
        verdict: str | None = None,
        q: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if scan_id:
            clauses.append("scan_id = ?")
            params.append(scan_id)
        if domain:
            clauses.append("domain = ?")
            params.append(domain)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if verdict:
            clauses.append("verdict = ?")
            params.append(verdict)
        if q and q.strip():
            like = f"%{q.strip()}%"
            clauses.append("(title LIKE ? OR rule_id LIKE ? OR evidence LIKE ? OR location LIKE ?)")
            params.extend([like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM findings {where} ORDER BY created_at DESC LIMIT ?"
        params.append(max(1, min(limit, 1000)))
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [self._decode_finding(r) for r in rows]

    def update_finding_verdict(self, finding_id: str, verdict: str, method: str = "") -> bool:
        with self._tx() as conn:
            cur = conn.execute(
                "UPDATE findings SET verdict = ?, validation_method = COALESCE(NULLIF(?, ''), validation_method) WHERE id = ?",
                (verdict, method, finding_id),
            )
            return cur.rowcount > 0

    @staticmethod
    def _decode_finding(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "scan_id": row["scan_id"],
            "rule_id": row["rule_id"],
            "title": row["title"],
            "domain": row["domain"],
            "severity": row["severity"],
            "confidence": row["confidence"],
            "description": row["description"],
            "evidence": row["evidence"],
            "location": row["location"],
            "remediation": row["remediation"],
            "verdict": row["verdict"],
            "validation_method": row["validation_method"],
            "provenance": row["provenance"],
            "framework_refs": json.loads(row["framework_refs_json"]),
            "metadata": json.loads(row["metadata_json"]),
            "created_at": row["created_at"],
        }

    # --- Feedback & Rule Stats ---

    def record_feedback(
        self, finding_id: str, scan_id: str, rule_id: str, verdict: str, note: str = ""
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO feedback (finding_id, scan_id, rule_id, verdict, note, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (finding_id, scan_id, rule_id, verdict, note, now),
            )
            conn.execute(
                "UPDATE findings SET verdict = ?, validation_method = 'human_feedback' WHERE id = ?",
                (verdict if verdict != "accepted_risk" else "confirmed", finding_id),
            )
        return {
            "finding_id": finding_id,
            "scan_id": scan_id,
            "rule_id": rule_id,
            "verdict": verdict,
            "note": note,
            "created_at": now,
        }

    def update_rule_stats(
        self,
        rule_id: str,
        *,
        hits_delta: int = 0,
        confirmed_delta: int = 0,
        fp_delta: int = 0,
        accepted_risk_delta: int = 0,
        confidence: float | None = None,
        tuned: bool = False,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with self._tx() as conn:
            existing = conn.execute(
                "SELECT * FROM rule_stats WHERE rule_id = ?", (rule_id,)
            ).fetchone()
            if existing is None:
                hits = max(0, hits_delta)
                confirmed = max(0, confirmed_delta)
                fps = max(0, fp_delta)
                accepted = max(0, accepted_risk_delta)
                conf = float(confidence if confidence is not None else 0.75)
                last_tuned = now if tuned else None
                conn.execute(
                    """
                    INSERT INTO rule_stats (
                        rule_id, hits, confirmed, false_positives, accepted_risk,
                        confidence, last_tuned_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (rule_id, hits, confirmed, fps, accepted, conf, last_tuned, now),
                )
            else:
                hits = max(0, existing["hits"] + hits_delta)
                confirmed = max(0, existing["confirmed"] + confirmed_delta)
                fps = max(0, existing["false_positives"] + fp_delta)
                accepted = max(0, existing["accepted_risk"] + accepted_risk_delta)
                conf = float(confidence if confidence is not None else existing["confidence"])
                last_tuned = now if tuned else existing["last_tuned_at"]
                conn.execute(
                    """
                    UPDATE rule_stats SET
                        hits = ?, confirmed = ?, false_positives = ?, accepted_risk = ?,
                        confidence = ?, last_tuned_at = ?, updated_at = ?
                    WHERE rule_id = ?
                    """,
                    (hits, confirmed, fps, accepted, conf, last_tuned, now, rule_id),
                )
            row = conn.execute(
                "SELECT * FROM rule_stats WHERE rule_id = ?", (rule_id,)
            ).fetchone()
        return dict(row)

    def get_rule_stats(self, rule_id: str | None = None) -> dict[str, Any] | list[dict[str, Any]]:
        with self._lock:
            if rule_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM rule_stats WHERE rule_id = ?", (rule_id,)
                ).fetchone()
                return dict(row) if row else {}
            rows = self._conn.execute(
                "SELECT * FROM rule_stats ORDER BY rule_id ASC"
            ).fetchall()
        return [dict(r) for r in rows]

    # --- Quarantine ---

    def add_quarantine_item(self, item: dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO quarantine (
                    id, scan_id, item_type, source_trust, reason,
                    payload_json, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item["id"],
                    item.get("scan_id", ""),
                    item.get("item_type", "lesson"),
                    item.get("source_trust", "UNTRUSTED_EXTERNAL"),
                    item.get("reason", ""),
                    json.dumps(item.get("payload", {})),
                    item.get("status", "pending"),
                    item.get("created_at", utc_now_iso()),
                ),
            )

    def get_quarantine_item(self, item_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM quarantine WHERE id = ?", (item_id,)
            ).fetchone()
        return self._decode_quarantine(row) if row else None

    def list_quarantine(self, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM quarantine WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM quarantine ORDER BY created_at DESC"
                ).fetchall()
        return [self._decode_quarantine(r) for r in rows]

    def decide_quarantine(self, item_id: str, status: str, note: str = "") -> bool:
        with self._tx() as conn:
            cur = conn.execute(
                "UPDATE quarantine SET status = ?, decided_at = ?, decision_note = ? WHERE id = ?",
                (status, utc_now_iso(), note, item_id),
            )
            return cur.rowcount > 0

    @staticmethod
    def _decode_quarantine(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "scan_id": row["scan_id"],
            "item_type": row["item_type"],
            "source_trust": row["source_trust"],
            "reason": row["reason"],
            "payload": json.loads(row["payload_json"]),
            "status": row["status"],
            "created_at": row["created_at"],
            "decided_at": row["decided_at"],
            "decision_note": row["decision_note"],
        }

    # --- Agent Events ---

    def add_agent_event(self, event: dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO agent_events (
                    id, scan_id, timestamp, event_type, agent, stage, step, message, data_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["id"],
                    event["scan_id"],
                    event.get("timestamp", utc_now_iso()),
                    event["event_type"],
                    event["agent"],
                    event.get("stage", ""),
                    int(event.get("step", 0)),
                    event.get("message", ""),
                    json.dumps(event.get("data", {})),
                ),
            )

    def list_agent_events(self, scan_id: str, limit: int = 500) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM agent_events WHERE scan_id = ? ORDER BY step ASC, timestamp ASC LIMIT ?",
                (scan_id, max(1, min(limit, 2000))),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "scan_id": r["scan_id"],
                "timestamp": r["timestamp"],
                "event_type": r["event_type"],
                "agent": r["agent"],
                "stage": r["stage"],
                "step": r["step"],
                "message": r["message"],
                "data": json.loads(r["data_json"]),
            }
            for r in rows
        ]

    # --- Approvals ---

    def upsert_approval(self, req: dict[str, Any]) -> None:
        with self._tx() as conn:
            conn.execute(
                """
                INSERT INTO approvals (
                    request_id, scan_id, agent, target_host, http_method,
                    path_prefix, risk_tier, ttl_sec, max_requests, max_bytes,
                    reason_code, status, created_at, decided_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(request_id) DO UPDATE SET
                    status=excluded.status,
                    decided_at=excluded.decided_at
                """,
                (
                    req["request_id"],
                    req.get("scan_id", ""),
                    req.get("agent", "egress_gateway"),
                    req["target_host"],
                    req.get("http_method", "GET"),
                    req.get("path_prefix", "/"),
                    req.get("risk_tier", "TIER_1_INTEL"),
                    int(req.get("ttl_sec", 300)),
                    int(req.get("max_requests", 5)),
                    int(req.get("max_bytes", 262144)),
                    req.get("reason_code", "external_egress_requires_hitl"),
                    req.get("status", "pending"),
                    req.get("created_at", utc_now_iso()),
                    req.get("decided_at"),
                ),
            )

    def get_approval(self, request_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE request_id = ?", (request_id,)
            ).fetchone()
        return dict(row) if row else None

    def list_approvals(self, status: str | None = "pending") -> list[dict[str, Any]]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM approvals WHERE status = ? ORDER BY created_at DESC",
                    (status,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM approvals ORDER BY created_at DESC"
                ).fetchall()
        return [dict(r) for r in rows]

    # --- Counts & Summary ---

    def count_summary(self) -> dict[str, Any]:
        with self._lock:
            episodes = self._conn.execute("SELECT COUNT(*) FROM episodes").fetchone()[0]
            scans = self._conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            findings = self._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            feedback = self._conn.execute("SELECT COUNT(*) FROM feedback").fetchone()[0]
            pending_q = self._conn.execute(
                "SELECT COUNT(*) FROM quarantine WHERE status = 'pending'"
            ).fetchone()[0]
            stats_row = self._conn.execute(
                "SELECT COALESCE(SUM(confirmed), 0), COALESCE(SUM(false_positives), 0), AVG(confidence) FROM rule_stats"
            ).fetchone()
        confirmed_total = int(stats_row[0] or 0)
        fp_total = int(stats_row[1] or 0)
        avg_conf = float(stats_row[2]) if stats_row[2] is not None else 0.75
        denom = confirmed_total + fp_total
        precision = round(confirmed_total / denom, 4) if denom > 0 else None
        return {
            "total_episodes": int(episodes),
            "total_scans": int(scans),
            "total_findings": int(findings),
            "total_feedback": int(feedback),
            "pending_quarantine": int(pending_q),
            "confirmed_total": confirmed_total,
            "false_positive_total": fp_total,
            "avg_confidence": round(avg_conf, 4),
            "precision_estimate": precision,
        }
