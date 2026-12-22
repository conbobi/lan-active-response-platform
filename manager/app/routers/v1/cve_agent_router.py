"""CVE lookup agent API (dormant unless AI_CVE_AGENT_ENABLED).

Read-only by design: the only mutation is loading public CVE/KEV data into the cache. No endpoint enables a
rule, blocks an IP or changes a host. Every route returns 404 while the feature flag is off.
"""
from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app.core.config import settings
from app.core.deps import get_db
from app.core.network_security import authenticate_operator_request
from app.models.cve_agent import CveCache, KevCache
from app.services.ai.decision_trace import app_session_factory
from app.services.cve_agent import agent as cve_agent
from app.services.cve_agent import model as cve_model
from app.services.cve_agent import sync as cve_sync

router = APIRouter(prefix="/cve-agent", tags=["CVE Lookup Agent"])

_SSE_HEADERS = {"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"}
CHAT_SYSTEM = ("Bạn là trợ lý tra cứu CVE cho SOC. CHỈ giải thích dựa trên DỮ LIỆU công cụ được cung cấp. "
               "KHÔNG nêu CVE nào ngoài dữ liệu đó. KHÔNG tự viết URL trong phần giải thích — nguồn sẽ được hệ "
               "thống đính kèm riêng. Trả lời ngắn gọn bằng tiếng Việt. Nếu dữ liệu thiếu, nói thẳng là thiếu.")


def _sse(event: str, data: Dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


class AskBody(BaseModel):
    question: str = Field(min_length=3, max_length=500)


class DraftBody(BaseModel):
    description: str = Field(default="", max_length=2000)
    state: Optional[Dict[str, Any]] = None       # previous intent, carried by the client (stateless server)
    confirm: bool = False
    citations: Optional[List[str]] = Field(default=None, max_length=20)


class ValidateBody(BaseModel):
    draft_yaml: str = Field(min_length=10, max_length=20000)


class CommitBody(BaseModel):
    draft_yaml: str = Field(min_length=10, max_length=20000)
    citations: Optional[List[str]] = Field(default=None, max_length=20)


class AutoblockBody(BaseModel):
    action: str = Field(default="block_ip", max_length=16)   # block_ip | isolate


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


@router.post("/chat")
async def chat(body: AskBody, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    """PHẦN 4: SSE chat. Only the explanation text streams; citations are structured and code-attached.

    Works with either AI_CHAT_MODEL (cloud Gemini stream or local Ollama stream); no cloud key -> local model.
    """
    _enabled()
    await authenticate_operator_request(authorization, db, write=False)
    ev = await cve_agent.gather_evidence(db, body.question)   # fast DB reads, before streaming starts
    messages = [{"role": "system", "content": CHAT_SYSTEM},
                {"role": "user", "content": f"Câu hỏi: {body.question}\n\nDỮ LIỆU công cụ (JSON — chỉ dùng cái "
                 f"này, không thêm CVE/URL nào khác):\n{ev['grounding']}"}]
    return StreamingResponse(chat_event_stream(ev, messages), media_type="text/event-stream", headers=_SSE_HEADERS)


async def chat_event_stream(ev: Dict[str, Any], messages, streamer=None):
    """SSE events for the chat: meta -> token* -> citations -> done. Only explanation text streams (4a/4b).

    ``streamer`` is injectable for tests; defaults to the model streamer (cloud or local per AI_CHAT_MODEL).
    """
    streamer = streamer or cve_model.stream
    yield _sse("meta", {"rows": ev["rows"], "sufficient": ev["sufficient"]})
    if ev["rows"] == 0:
        yield _sse("token", {"text": "Chưa tìm thấy CVE/KEV khớp trong dữ liệu đã tải. "})
        yield _sse("citations", {"citations": [], "missing": ev["missing"]})
        yield _sse("done", {})
        return
    streamed = False
    try:
        async for chunk in streamer(messages):
            streamed = True
            yield _sse("token", {"text": chunk})
    except cve_model.ModelUnavailable as exc:
        if not streamed:
            yield _sse("token", {"text": cve_agent._grounded_summary(ev["observations"])})
        yield _sse("error", {"detail": str(exc)[:160]})
    if not streamed:
        yield _sse("token", {"text": cve_agent._grounded_summary(ev["observations"])})
    # 4b: citations are DATA attached by code (only links the tools returned); never from the model's prose.
    yield _sse("citations", {"citations": ev["citations"], "missing": [] if ev["sufficient"] else ev["missing"]})
    yield _sse("done", {})


@router.post("/rule/draft")
async def rule_draft_turn(body: DraftBody, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    """PHẦN 5: paraphrase -> confirm -> DRAFT Sigma. Never written to detection_rules/policies; never enabled."""
    _enabled()
    await authenticate_operator_request(authorization, db, write=False)
    from app.services.cve_agent import rule_draft
    return await rule_draft.draft_turn(body.description, state=body.state, confirm=body.confirm,
                                       citations=body.citations)


@router.post("/rule/validate")
async def rule_validate(body: ValidateBody, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    """PHẦN 6: validate a DRAFT via the existing Agent B (ValidationService). Never enables the rule."""
    _enabled()
    await authenticate_operator_request(authorization, db, write=False)
    from app.services.ai.validation_service import ValidationService
    result = await ValidationService().validate_rule(body.draft_yaml)
    result["persisted"] = False      # Agent B only judges; this endpoint never writes or enables a rule.
    result["enabled"] = False
    return result


@router.post("/rule/commit", status_code=201)
async def rule_commit(body: CommitBody, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    """PHẦN 7: ADMIN chốt a draft into AI Harvest + Policies in one transaction (alert-only, idempotent).

    Commits even with 0 matches in old logs (preventive). Requires Agent B engine-supported + ≥1 source link.
    The model never calls this — only an admin action does. The rule is created ALERT-ONLY (no auto-block).
    """
    _enabled()
    actor = await _admin(db, authorization)
    from app.services.cve_agent.commit import commit_rule, CommitError
    try:
        return await commit_rule(db, body.draft_yaml, actor=actor, citations=body.citations)
    except CommitError as exc:
        raise HTTPException(422, exc.reason)


@router.post("/rule/{commit_id}/autoblock")
async def rule_autoblock(commit_id: str, body: AutoblockBody,
                         authorization: Optional[str] = Header(None), db=Depends(get_db)):
    """PHẦN 8c: a SEPARATE admin action turns a committed alert-only rule into auto-block (edits the Policy only)."""
    _enabled()
    actor = await _admin(db, authorization)
    from app.services.cve_agent.commit import enable_autoblock, CommitError
    try:
        return await enable_autoblock(db, commit_id, actor=actor, action=body.action)
    except CommitError as exc:
        raise HTTPException(404 if "Không tìm thấy" in exc.reason else 422, exc.reason)


@router.get("/incident/{incident_id}/related-cves")
async def incident_related_cves(incident_id: str,
                                authorization: Optional[str] = Header(None), db=Depends(get_db)):
    """PHẦN 9: grounded CVE enrichment for an incident — local DB reads, code-attached links, no cloud call.

    Optional, flag-gated; does not touch the triage flow. Returns related CVE/KEV + committed CVE-agent rules.
    """
    _enabled()
    await authenticate_operator_request(authorization, db, write=False)
    from app.services.cve_agent.enrich import related_cves_for_incident
    return await related_cves_for_incident(db, incident_id)
