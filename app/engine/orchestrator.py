"""CyberOrchestrator: bounded multi-agent supervisor with SSE streaming and kill switch."""

from __future__ import annotations

import logging
import queue
import threading
import time
from typing import Any

from app.config import Settings
from app.db import Database
from app.engine.agents import (
    AgentContext,
    AppSecAgent,
    BaseAgent,
    CriticAgent,
    NetworkAgent,
    OsAgent,
    ReporterAgent,
    SafeValidatorAgent,
    WebAppSecAgent,
)
from app.engine.learning import LearningEngine
from app.engine.llm_provider import LLMProvider
from app.schemas import (
    AgentEvent,
    Domain,
    RunStatus,
    ScanRequest,
    ValidationVerdict,
    new_id,
    utc_now_iso,
)
from app.security.audit_log import AuditLog
from app.security.egress_gateway import EgressGateway
from app.security.scope_guard import ScopeGuard

logger = logging.getLogger("cyberguard.orchestrator")

_TERMINAL_EVENTS = {"scan_complete", "error"}


class CyberOrchestrator:
    """Supervises the strictly defensive multi-agent pipeline with budget, timeout, and abort controls."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        audit_log: AuditLog,
        scope_guard: ScopeGuard,
        egress_gateway: EgressGateway,
        learning: LearningEngine,
        llm: LLMProvider,
    ) -> None:
        self.settings = settings
        self.db = db
        self.audit_log = audit_log
        self.scope_guard = scope_guard
        self.egress_gateway = egress_gateway
        self.learning = learning
        self.llm = llm

        self._lock = threading.RLock()
        self._abort_events: dict[str, threading.Event] = {}
        self._subscribers: dict[str, list[queue.Queue[AgentEvent | None]]] = {}
        self._active_threads: dict[str, threading.Thread] = {}

        self._domain_agents: list[tuple[Domain, BaseAgent]] = [
            (Domain.OS, OsAgent()),
            (Domain.NETWORK, NetworkAgent()),
            (Domain.APP, AppSecAgent()),
            (Domain.WEBAPP, WebAppSecAgent()),
        ]
        self._validator = SafeValidatorAgent()
        self._reporter = ReporterAgent()
        self._critic = CriticAgent()

    def subscribe(self, run_id: str) -> queue.Queue[AgentEvent | None]:
        """Register an SSE subscriber queue for a scan run."""
        q: queue.Queue[AgentEvent | None] = queue.Queue(maxsize=500)
        with self._lock:
            self._subscribers.setdefault(run_id, []).append(q)
        return q

    def unsubscribe(self, run_id: str, q: queue.Queue[AgentEvent | None]) -> None:
        with self._lock:
            subs = self._subscribers.get(run_id, [])
            if q in subs:
                subs.remove(q)
            if not subs and run_id in self._subscribers:
                del self._subscribers[run_id]

    def _broadcast(self, event: AgentEvent) -> None:
        self.db.add_agent_event(event.model_dump())
        with self._lock:
            subs = list(self._subscribers.get(event.scan_id, []))
        for q in subs:
            try:
                q.put_nowait(event)
            except queue.Full:
                pass
        if event.event_type in _TERMINAL_EVENTS:
            for q in subs:
                try:
                    q.put_nowait(None)
                except queue.Full:
                    pass

    def is_running(self, run_id: str) -> bool:
        with self._lock:
            t = self._active_threads.get(run_id)
            return bool(t and t.is_alive())

    def abort_scan(self, run_id: str) -> dict[str, Any]:
        """Trigger emergency kill switch for an active scan."""
        with self._lock:
            ev = self._abort_events.get(run_id)
            if ev is not None:
                ev.set()
        scan = self.db.get_scan(run_id)
        if scan is None:
            raise KeyError(f"scan_not_found: {run_id}")
        scan["status"] = RunStatus.ABORTED.value
        scan["completed_at"] = scan.get("completed_at") or utc_now_iso()
        self.db.upsert_scan(scan)
        self.audit_log.append("scan_aborted", {"run_id": run_id}, actor="orchestrator", severity="WARNING")
        return {"run_id": run_id, "status": RunStatus.ABORTED.value}

    def start_scan_async(self, request: ScanRequest) -> dict[str, Any]:
        """Persist QUEUED scan record and launch the pipeline in a background daemon thread."""
        run_id = new_id("run")
        max_steps = request.max_steps or self.settings.DEFAULT_MAX_STEPS
        domains = [d.value if isinstance(d, Domain) else str(d) for d in request.domains]
        created_at = utc_now_iso()
        initial_scan = {
            "run_id": run_id,
            "target": request.target,
            "mode": request.mode,
            "status": RunStatus.QUEUED.value,
            "domains": domains,
            "risk_score": 0.0,
            "findings_count": 0,
            "confirmed_count": 0,
            "false_positive_count": 0,
            "step_count": 0,
            "max_steps": max_steps,
            "provider": self.llm.provider,
            "duration_ms": 0,
            "summary": {},
            "remediation_plans": [],
            "created_at": created_at,
            "completed_at": None,
        }
        self.db.upsert_scan(initial_scan)
        abort_ev = threading.Event()
        with self._lock:
            self._abort_events[run_id] = abort_ev
            thread = threading.Thread(
                target=self._execute_pipeline,
                args=(run_id, request, created_at, abort_ev),
                name=f"cyberguard-{run_id}",
                daemon=True,
            )
            self._active_threads[run_id] = thread
        thread.start()
        return {"run_id": run_id, "status": RunStatus.QUEUED.value, "created_at": created_at}

    def run_scan_sync(self, request: ScanRequest) -> dict[str, Any]:
        """Execute the full defensive scan pipeline synchronously (CLI & unit tests)."""
        run_id = new_id("run")
        created_at = utc_now_iso()
        abort_ev = threading.Event()
        with self._lock:
            self._abort_events[run_id] = abort_ev
        return self._execute_pipeline(run_id, request, created_at, abort_ev)

    def _execute_pipeline(
        self,
        run_id: str,
        request: ScanRequest,
        created_at: str,
        abort_ev: threading.Event,
    ) -> dict[str, Any]:
        start_mono = time.monotonic()
        max_steps = request.max_steps or self.settings.DEFAULT_MAX_STEPS
        domains = [d.value if isinstance(d, Domain) else str(d) for d in request.domains]
        domain_set = set(domains)

        context = AgentContext(
            run_id=run_id,
            request=request,
            settings=self.settings,
            db=self.db,
            audit_log=self.audit_log,
            scope_guard=self.scope_guard,
            egress_gateway=self.egress_gateway,
            learning=self.learning,
            llm=self.llm,
            emit_fn=self._broadcast,
            abort_event=abort_ev,
            max_steps=max_steps,
            timeout_sec=self.settings.DEFAULT_TIMEOUT_SEC,
            start_monotonic=start_mono,
            status=RunStatus.RUNNING,
        )

        self.db.upsert_scan(
            {
                "run_id": run_id,
                "target": request.target,
                "mode": request.mode,
                "status": RunStatus.RUNNING.value,
                "domains": domains,
                "max_steps": max_steps,
                "provider": self.llm.provider,
                "created_at": created_at,
            }
        )
        self.audit_log.append(
            "scan_started",
            {"run_id": run_id, "target": request.target, "mode": request.mode, "domains": domains},
            actor="orchestrator",
        )

        try:
            # Stage 0: ScopeGuard check
            context.emit(
                "stage_start",
                "scope_guard",
                stage="scope_check",
                message=f"Evaluating fail-closed scope policy for '{request.target}' ({request.mode} mode).",
            )
            scope_dec = self.scope_guard.classify_action(
                request.target, action="passive_scan", mode=request.mode
            )
            if not scope_dec.allowed:
                context.record_blocked("scope", "target_authorization", scope_dec.reason)
                context.notes.append(f"ScopeGuard note: {scope_dec.reason} (offline analysis continues safely).")
                if request.mode in {"passive", "full"}:
                    context.status = RunStatus.DEGRADED_OFFLINE
            context.emit(
                "stage_complete",
                "scope_guard",
                stage="scope_check",
                message=f"Scope decision: allowed={scope_dec.allowed}, tier={scope_dec.risk_tier}, reason={scope_dec.reason}",
                data={
                    "allowed": scope_dec.allowed,
                    "risk_tier": str(scope_dec.risk_tier),
                    "reason": scope_dec.reason,
                },
            )

            # Build ordered pipeline
            stages: list[BaseAgent] = [
                agent for dom, agent in self._domain_agents if dom.value in domain_set
            ]
            stages.extend([self._validator, self._reporter, self._critic])

            for agent in stages:
                if context.should_abort():
                    context.status = RunStatus.ABORTED
                    context.emit(
                        "error",
                        "orchestrator",
                        stage=agent.stage,
                        message="Scan aborted by operator kill switch.",
                    )
                    break

                if context.is_timed_out():
                    context.status = RunStatus.HALTED_BUDGET
                    context.emit(
                        "error",
                        "orchestrator",
                        stage=agent.stage,
                        message=f"Scan halted after wall-clock timeout ({context.timeout_sec}s).",
                    )
                    break

                if not context.consume_step():
                    context.status = RunStatus.HALTED_BUDGET
                    context.emit(
                        "stage_complete",
                        "orchestrator",
                        stage="budget_guard",
                        message=f"max_steps={context.max_steps} budget reached; halting remaining stages.",
                    )
                    break

                context.emit(
                    "stage_start",
                    agent.name,
                    stage=agent.stage,
                    message=f"Starting {agent.role} ({agent.name})...",
                )
                try:
                    result = agent.run(context)
                    if result.findings:
                        context.findings.extend(result.findings)
                    context.emit(
                        "stage_complete",
                        agent.name,
                        stage=agent.stage,
                        message=result.summary,
                        data={"ok": result.ok, "findings_added": len(result.findings), **result.metadata},
                    )
                except Exception as exc:
                    logger.exception("Agent %s failed on scan %s", agent.name, run_id)
                    context.record_gap(agent.name, agent.stage, f"agent_error: {exc}")
                    context.emit(
                        "error",
                        agent.name,
                        stage=agent.stage,
                        message=f"Agent {agent.name} encountered an error: {exc}",
                    )

            # Finalize status if still running
            if context.status == RunStatus.RUNNING:
                if context.blocked_checks and request.mode in {"passive", "full"}:
                    context.status = RunStatus.DEGRADED_OFFLINE
                else:
                    context.status = RunStatus.COMPLETED

            # Ensure critic runs even on budget halt if not already executed
            duration_ms = int((time.monotonic() - start_mono) * 1000)
            completed_at = utc_now_iso()

            # Persist findings
            findings_dicts = [f.model_dump() for f in context.findings]
            self.db.insert_findings(findings_dicts)

            confirmed_count = sum(
                1
                for f in context.findings
                if (f.verdict.value if isinstance(f.verdict, ValidationVerdict) else str(f.verdict))
                == ValidationVerdict.CONFIRMED.value
            )
            fp_count = sum(
                1
                for f in context.findings
                if (f.verdict.value if isinstance(f.verdict, ValidationVerdict) else str(f.verdict))
                == ValidationVerdict.FALSE_POSITIVE.value
            )

            summary_obj = {
                "executive_summary": context.executive_summary,
                "grade": context.grade,
                "risk_score": context.risk_score,
                "os_info": context.os_info,
                "telemetry_gaps": context.telemetry_gaps,
                "blocked_checks": context.blocked_checks,
                "notes": context.notes,
                "touched_untrusted": context.touched_untrusted,
                "injection_suspected": context.injection_suspected,
                "mistakes_logged": len(context.mistakes_logged),
                "learning_updates": context.learning_updates,
            }
            plans_dicts = [p.model_dump() for p in context.remediation_plans]

            final_record = {
                "run_id": run_id,
                "target": request.target,
                "mode": request.mode,
                "status": context.status.value,
                "domains": domains,
                "risk_score": context.risk_score,
                "findings_count": len(findings_dicts),
                "confirmed_count": confirmed_count,
                "false_positive_count": fp_count,
                "step_count": context.step_count,
                "max_steps": context.max_steps,
                "provider": self.llm.provider,
                "duration_ms": duration_ms,
                "summary": summary_obj,
                "remediation_plans": plans_dicts,
                "created_at": created_at,
                "completed_at": completed_at,
            }
            self.db.upsert_scan(final_record)
            self.audit_log.append(
                "scan_completed",
                {
                    "run_id": run_id,
                    "status": context.status.value,
                    "findings_count": len(findings_dicts),
                    "risk_score": context.risk_score,
                    "duration_ms": duration_ms,
                },
                actor="orchestrator",
            )
            context.emit(
                "scan_complete",
                "orchestrator",
                stage="complete",
                message=f"Scan {run_id} finished with status {context.status.value} ({len(findings_dicts)} findings, risk {context.risk_score}/100).",
                data={
                    "run_id": run_id,
                    "status": context.status.value,
                    "findings_count": len(findings_dicts),
                    "risk_score": context.risk_score,
                    "grade": context.grade,
                    "duration_ms": duration_ms,
                },
            )
            final_record["findings"] = findings_dicts
            final_record["agent_events"] = self.db.list_agent_events(run_id)
            return final_record
        except Exception as exc:
            logger.exception("Fatal orchestrator error on scan %s", run_id)
            duration_ms = int((time.monotonic() - start_mono) * 1000)
            failed_record = {
                "run_id": run_id,
                "target": request.target,
                "mode": request.mode,
                "status": RunStatus.FAILED.value,
                "domains": domains,
                "max_steps": max_steps,
                "provider": self.llm.provider,
                "duration_ms": duration_ms,
                "summary": {"error": str(exc)},
                "created_at": created_at,
                "completed_at": utc_now_iso(),
            }
            self.db.upsert_scan(failed_record)
            self.audit_log.append(
                "scan_failed", {"run_id": run_id, "error": str(exc)}, actor="orchestrator", severity="ERROR"
            )
            context.emit("error", "orchestrator", stage="fatal", message=f"Scan failed: {exc}")
            return failed_record
        finally:
            with self._lock:
                self._abort_events.pop(run_id, None)
                self._active_threads.pop(run_id, None)
