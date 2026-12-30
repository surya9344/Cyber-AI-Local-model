"""Self-learning console endpoints: summary, FTS5 episodes, mistakes, lessons, quarantine, replay."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.api.deps import ContainerDep
from app.schemas import QuarantineDecisionRequest

router = APIRouter(prefix="/learning", tags=["learning"])


@router.get("/summary")
def learning_summary(c: ContainerDep) -> dict:
    return c.learning.get_summary()


@router.get("/episodes")
def list_episodes(
    c: ContainerDep,
    limit: int = Query(default=50, ge=1, le=500),
    q: str = Query(default=""),
) -> dict:
    return {"episodes": c.db.search_episodes(query=q, limit=limit)}


@router.get("/mistakes")
def list_mistakes(
    c: ContainerDep,
    limit: int = Query(default=50, ge=1, le=500),
) -> dict:
    return {"mistakes": c.learning.list_mistakes(limit=limit)}


@router.get("/lessons")
def list_lessons(c: ContainerDep) -> dict:
    return {"lessons": c.learning.list_lessons()}


@router.get("/quarantine")
def list_quarantine(
    c: ContainerDep,
    status: str | None = Query(default="pending"),
) -> dict:
    filt = None if status in (None, "", "all") else status
    return {"items": c.db.list_quarantine(status=filt)}


@router.post("/quarantine/{item_id}/decision")
def decide_quarantine(
    item_id: str,
    body: QuarantineDecisionRequest,
    c: ContainerDep,
) -> dict:
    try:
        return c.learning.decide_quarantine(item_id, body.decision, body.note)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/replay")
def replay_regression(c: ContainerDep) -> dict:
    return c.learning.run_regression_replay()
