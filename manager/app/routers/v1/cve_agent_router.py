"""CVE lookup agent API (dormant unless AI_CVE_AGENT_ENABLED).

Read-only by design: the only mutation is loading public CVE/KEV data into the cache. No endpoint enables a
rule, blocks an IP or changes a host. Every route returns 404 while the feature flag is off.
"""
from __future__ import annotations

import time
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app.core.config import settings
from app.core.deps import get_db
from app.core.network_security import authenticate_operator_request
from app.models.cve_agent import CveCache, KevCache
from app.services.ai.decision_trace import app_session_factory
from app.services.cve_agent import agent as cve_agent
from app.services.cve_agent import sync as cve_sync

router = APIRouter(prefix="/cve-agent", tags=["CVE Lookup Agent"])


class AskBody(BaseModel):
    question: str = Field(min_length=3, max_length=500)


def _enabled() -> None:
    if not settings.AI_CVE_AGENT_ENABLED:
        raise HTTPException(404, "CVE agent đang tắt (AI_CVE_AGENT_ENABLED=false)")


async def _admin(db, authorization):
    actor, _ = await authenticate_operator_request(authorization, db, write=True, allowed_write_roles={"admin"})
    return actor


@router.get("/status")
async def status(authorization: Optional[str] = Header(None), db=Depends(get_db)):
    _enabled()
    await authenticate_operator_request(authorization, db, write=False)
    cve_n = await db.scalar(select(func.count()).select_from(CveCache))
    kev_n = await db.scalar(select(func.count()).select_from(KevCache))
    newest = await db.scalar(select(func.max(CveCache.modified_at)))
    return {"enabled": True, "cve_cached": cve_n, "kev_cached": kev_n,
            "newest_cve_modified": newest.isoformat() if newest else None,
            "chat_model": settings.AI_CHAT_MODEL, "last_sync": cve_sync.last_result or None}


@router.post("/sync", status_code=202)
async def manual_sync(request: Request, background: BackgroundTasks,
                      authorization: Optional[str] = Header(None), db=Depends(get_db)):
    _enabled()
    actor = await _admin(db, authorization)
    if cve_sync.sync_lock().locked():
        raise HTTPException(409, "Đang có một lượt tải chạy")
    factory = app_session_factory(request.app)

    async def job():
        await cve_sync.run_sync(factory, trigger=f"manual:{actor}")

    background.add_task(job)
    return {"status": "STARTED", "message": "Đang tải CVE/KEV ở nền. Xem /cve-agent/status."}


@router.post("/ask")
async def ask(body: AskBody, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    _enabled()
    await authenticate_operator_request(authorization, db, write=False)
    return await cve_agent.answer_question(db, body.question, now=time.monotonic())
