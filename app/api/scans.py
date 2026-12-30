"""Scans REST + SSE streaming + JSON/Markdown report export endpoints."""

from __future__ import annotations

import asyncio
import json
import queue
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse, Response, StreamingResponse

from app.api.deps import ContainerDep
from app.engine.agents.reporter_agent import render_markdown_report
from app.schemas import ScanRequest

router = APIRouter(tags=["scans"])


def _format_sse(event_type: str, data: dict[str, Any]) -> str:
    payload = json.dumps(data, ensure_ascii=False)
    return f"event: {event_type}\ndata: {payload}\n\n"


@router.post("/scans", status_code=201)
def create_scan(req: ScanRequest, c: ContainerDep) -> dict:
    return c.orchestrator.start_scan_async(req)


@router.get("/scans")
def list_scans(
    c: ContainerDep,
    limit: int = Query(default=50, ge=1, le=200),
) -> dict:
    return {"scans": c.db.list_scans(limit=limit)}


@router.get("/scans/{run_id}")
def get_scan(run_id: str, c: ContainerDep) -> dict:
    scan = c.db.get_scan(run_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan '{run_id}' not found")
    scan["findings"] = c.db.list_findings(scan_id=run_id, limit=500)
    scan["agent_events"] = c.db.list_agent_events(run_id, limit=500)
    return scan


@router.post("/scans/{run_id}/abort")
def abort_scan(run_id: str, c: ContainerDep) -> dict:
    try:
        return c.orchestrator.abort_scan(run_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/scans/{run_id}/stream")
async def stream_scan(run_id: str, c: ContainerDep) -> StreamingResponse:
    scan = c.db.get_scan(run_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan '{run_id}' not found")

    sub_q = c.orchestrator.subscribe(run_id)

    async def event_generator():
        try:
            # Replay any events already persisted so late subscribers never miss trace steps
            seen_ids: set[str] = set()
            existing = c.db.list_agent_events(run_id, limit=500)
            for evt in existing:
                seen_ids.add(evt["id"])
                yield _format_sse(evt["event_type"], evt)

            if scan.get("status") in {"COMPLETED", "DEGRADED_OFFLINE", "HALTED_BUDGET", "ABORTED", "FAILED"}:
                if not any(e["event_type"] == "scan_complete" for e in existing):
                    yield _format_sse("scan_complete", {"run_id": run_id, "status": scan["status"]})
                return

            idle_ticks = 0
            while idle_ticks < 240:  # up to ~120s
                try:
                    item = sub_q.get_nowait()
                    idle_ticks = 0
                    if item is None:
                        break
                    dump = item.model_dump()
                    if dump["id"] not in seen_ids:
                        seen_ids.add(dump["id"])
                        yield _format_sse(dump["event_type"], dump)
                except queue.Empty:
                    idle_ticks += 1
                    if not c.orchestrator.is_running(run_id):
                        latest = c.db.get_scan(run_id)
                        if latest and latest.get("status") in {
                            "COMPLETED",
                            "DEGRADED_OFFLINE",
                            "HALTED_BUDGET",
                            "ABORTED",
                            "FAILED",
                        }:
                            # Flush remaining persisted events
                            for evt in c.db.list_agent_events(run_id, limit=500):
                                if evt["id"] not in seen_ids:
                                    seen_ids.add(evt["id"])
                                    yield _format_sse(evt["event_type"], evt)
                            break
                    if idle_ticks % 10 == 0:
                        yield ": keepalive\n\n"
                    await asyncio.sleep(0.25)
        finally:
            c.orchestrator.unsubscribe(run_id, sub_q)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/scans/{run_id}/export")
def export_scan(
    run_id: str,
    c: ContainerDep,
    format: str = Query(default="json", pattern="^(json|markdown)$"),
) -> Response:
    scan = c.db.get_scan(run_id)
    if scan is None:
        raise HTTPException(status_code=404, detail=f"Scan '{run_id}' not found")
    scan["findings"] = c.db.list_findings(scan_id=run_id, limit=500)
    scan["agent_events"] = c.db.list_agent_events(run_id, limit=500)
    safe_id = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in run_id)[:48]

    if format == "markdown":
        md = render_markdown_report(scan)
        return Response(
            content=md,
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="cyberguard-report-{safe_id}.md"'},
        )
    return JSONResponse(
        content=scan,
        headers={"Content-Disposition": f'attachment; filename="cyberguard-report-{safe_id}.json"'},
    )
