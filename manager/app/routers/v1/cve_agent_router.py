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
from app.models.cve_agent import CveAgentRule, CveCache, KevCache
from app.services.ai.decision_trace import app_session_factory
from app.services.cve_agent import agent as cve_agent
from app.services.cve_agent import job_worker
from app.services.cve_agent import model as cve_model
from app.services.cve_agent import sync as cve_sync

router = APIRouter(prefix="/cve-agent", tags=["CVE Lookup Agent"])

_SSE_HEADERS = {"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"}
CHAT_SYSTEM = ("Bạn là trợ lý tra cứu CVE cho SOC. CHỈ giải thích dựa trên DỮ LIỆU công cụ được cung cấp. "
               "KHÔNG nêu CVE nào ngoài dữ liệu đó. KHÔNG tự viết URL trong phần giải thích — nguồn sẽ được hệ "
               "thống đính kèm riêng. Nếu người dùng hỏi về một mã CVE cụ thể, trả lời ĐÚNG về CVE đó: tóm tắt "
               "lỗ hổng, chuỗi/tiến trình khai thác điển hình, dấu hiệu nhận biết (IOC), nguồn log và sự kiện cần "
               "giám sát, sản phẩm/phiên bản bị ảnh hưởng và mức độ (CVSS). Trả lời ngắn gọn bằng tiếng Việt. "
               "Nếu dữ liệu thiếu, nói thẳng là thiếu.")

# Giọng cho quản trị viên không chuyên (dùng khi AI_CVE_INTENT_ROUTER_ENABLED bật): trả lời thẳng câu hỏi trước,
# không liệt kê các mục "dữ liệu thiếu", không ký hiệu Markdown (giao diện hiển thị chữ thô).
CHAT_SYSTEM_PLAIN = (
    "Bạn là trợ lý tra cứu lỗ hổng bảo mật cho một quản trị viên KHÔNG chuyên về kỹ thuật. CHỈ dùng DỮ LIỆU công cụ "
    "được cung cấp. KHÔNG nêu CVE nào ngoài dữ liệu đó. KHÔNG tự viết URL — nguồn được hệ thống đính kèm riêng.\n"
    "Cách trả lời:\n"
    "1. Câu đầu tiên trả lời thẳng điều được hỏi.\n"
    "2. Sau đó tối đa 4 gạch đầu dòng ngắn (bắt đầu bằng '- '), lời lẽ dễ hiểu: lỗ hổng cho phép kẻ tấn công làm gì; "
    "phần mềm và phiên bản nào bị ảnh hưởng; mức độ nghiêm trọng; nên làm gì.\n"
    "3. Phần 'nên làm gì': dùng required_action nếu DỮ LIỆU có; nếu không có thì chỉ khuyên cập nhật lên bản đã vá "
    "hoặc ngừng dùng bản bị ảnh hưởng. Không bịa tên bản vá, lệnh hay bước cụ thể.\n"
    "4. Mục nào DỮ LIỆU không có thì BỎ QUA, không liệt kê là 'thiếu'. Chỉ nói thiếu khi chính điều được hỏi không có "
    "trong DỮ LIỆU.\n"
    "5. in_cisa_kev = true nghĩa là đã ghi nhận bị khai thác ngoài thực tế. in_cisa_kev = false chỉ nghĩa là chưa có "
    "trong danh mục CISA KEV — KHÔNG được kết luận là chưa từng bị khai thác.\n"
    "6. Giải thích thuật ngữ khó bằng vài chữ trong ngoặc. Không dùng ký hiệu Markdown (**, #, `). Viết tiếng Việt "
    "có dấu, tối đa khoảng 120 từ.")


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


class JobCreateBody(BaseModel):
    cve_id: Optional[str] = Field(default=None, max_length=32)
    input_text: Optional[str] = Field(default=None, max_length=4000)
    incident_id: Optional[str] = Field(default=None, max_length=64)
    citations: Optional[List[str]] = Field(default=None, max_length=20)


class JobDraftUpdateBody(BaseModel):
    draft_yaml: str = Field(min_length=10, max_length=20000)


class JobApproveBody(BaseModel):
    draft_yaml: Optional[str] = Field(default=None, max_length=20000)
    citations: Optional[List[str]] = Field(default=None, max_length=20)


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
    # Agent A may be a cloud model: only PUBLIC text leaves the host. The question is sent with internal host names
    # and IPs masked, and only the public part of the note (e.g. KEV status) — never the per-host inventory line.
    asked = ev.get("public_question") or cve_agent.public_question(body.question)
    shown = ev.get("public_note", "")
    system = CHAT_SYSTEM_PLAIN if settings.AI_CVE_INTENT_ROUTER_ENABLED else CHAT_SYSTEM
    messages = [{"role": "system", "content": system},
                {"role": "user", "content": f"Câu hỏi: {asked}\n\nDỮ LIỆU công cụ (JSON — chỉ dùng cái "
                 f"này, không thêm CVE/URL nào khác):\n{ev['grounding']}"
                 + (f"\n\nĐã hiển thị cho người dùng, không lặp lại: {shown}" if shown else "")}]
    return StreamingResponse(chat_event_stream(ev, messages), media_type="text/event-stream", headers=_SSE_HEADERS)


async def chat_event_stream(ev: Dict[str, Any], messages, streamer=None):
    """SSE events for the chat: meta -> token* -> citations -> done. Only explanation text streams (4a/4b).

    ``streamer`` is injectable for tests; defaults to the model streamer (cloud or local per AI_CHAT_MODEL).
    """
    streamer = streamer or cve_model.stream
    # ``source``: "clarify" = the assistant asked back, "internal" = computed by code from this system's own data
    # (no model), "public" = CVE/KEV lookup. The UI labels the evidence line accordingly.
    kind = ev.get("intent") or ""
    source = "clarify" if kind.startswith("clarify") else "internal" if (kind or ev.get("answer")) else "public"
    yield _sse("meta", {"rows": ev["rows"], "sufficient": ev["sufficient"], "source": source})
    if ev.get("answer"):     # built by code from internal data (host inventory or a rule-intent prompt): no model
        yield _sse("token", {"text": ev["answer"]})
        if ev.get("action"):     # e.g. rule_confirm: the frontend renders a Có/Không affordance from this payload
            yield _sse("action", ev["action"])
        if ev.get("suggestions"):    # follow-up questions the assistant can certainly answer (clickable chips)
            yield _sse("suggestions", {"items": ev["suggestions"], "intent": ev.get("intent")})
        yield _sse("citations", {"citations": ev["citations"], "missing": ev["missing"]})
        yield _sse("done", {})
        return
    if ev.get("note"):
        yield _sse("token", {"text": ev["note"] + "\n\n"})
    if ev["rows"] == 0:
        # ``fallback`` (intent router on) says what was searched and what to ask next instead of a dead end.
        yield _sse("token", {"text": ev.get("fallback") or "Chưa tìm thấy CVE/KEV khớp trong dữ liệu đã tải. "})
        if ev.get("suggestions"):
            yield _sse("suggestions", {"items": ev["suggestions"], "intent": "not_found"})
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
        else:
            # The reply was cut off mid-way: say so and give the grounded rows, instead of ending as if complete.
            yield _sse("token", {"text": "\n\n(Câu trả lời bị ngắt giữa chừng — bạn hãy hỏi lại. Dữ liệu gốc đã tra được:)\n"
                                         + cve_agent._grounded_summary(ev["observations"])})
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


# ── Phase B: Harvest Job Lifecycle + Real Step Streaming ───────────────────

@router.post("/rule/job", status_code=201)
async def create_rule_job(
    request: Request,
    body: JobCreateBody,
    authorization: Optional[str] = Header(None),
    db=Depends(get_db),
):
    """Create (or return idempotent existing) harvest rule job from cve_id or input_text."""
    _enabled()
    actor, _ = await authenticate_operator_request(authorization, db, write=False)
    try:
        job, deduplicated = await job_worker.create_or_get_job(
            db,
            cve_id=body.cve_id,
            input_text=body.input_text,
            incident_id=body.incident_id,
            citations=body.citations,
            actor=actor,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc))

    if not deduplicated and job.status == "queued":
        factory = app_session_factory(request.app)
        job_worker.launch_job(factory, job.id)

    payload = job_worker.serialize_job(job)
    payload["deduplicated"] = deduplicated
    return payload


@router.get("/rule/jobs")
async def list_rule_jobs(
    limit: int = 25,
    authorization: Optional[str] = Header(None),
    db=Depends(get_db),
):
    """List recent harvest rule jobs ordered by latest update."""
    _enabled()
    await authenticate_operator_request(authorization, db, write=False)
    rows = (
        await db.scalars(
            select(CveAgentRule)
            .order_by(CveAgentRule.updated_at.desc(), CveAgentRule.committed_at.desc())
            .limit(min(max(limit, 1), 100))
        )
    ).all()
    return {"items": [job_worker.serialize_job(r) for r in rows]}


@router.get("/rule/job/{job_id}")
async def get_rule_job(
    job_id: str,
    authorization: Optional[str] = Header(None),
    db=Depends(get_db),
):
    """Fetch durable snapshot of a harvest rule job (survives page leave/reload)."""
    _enabled()
    await authenticate_operator_request(authorization, db, write=False)
    job = await db.get(CveAgentRule, job_id)
    if job is None:
        raise HTTPException(404, "Không tìm thấy job")
    return job_worker.serialize_job(job)


@router.get("/rule/job/{job_id}/stream")
async def stream_rule_job(
    request: Request,
    job_id: str,
    authorization: Optional[str] = Header(None),
    db=Depends(get_db),
):
    """SSE stream of real backend steps & status transitions for a harvest rule job."""
    _enabled()
    await authenticate_operator_request(authorization, db, write=False)
    job = await db.get(CveAgentRule, job_id)
    if job is None:
        raise HTTPException(404, "Không tìm thấy job")
    factory = app_session_factory(request.app)
    return StreamingResponse(
        job_worker.stream_job_events(factory, job_id),
        media_type="text/event-stream",
        headers=_SSE_HEADERS,
    )


@router.put("/rule/job/{job_id}/draft")
async def edit_rule_job_draft(
    job_id: str,
    body: JobDraftUpdateBody,
    authorization: Optional[str] = Header(None),
    db=Depends(get_db),
):
    """Analyst edits draft YAML manually -> re-validates with Agent B (stays draft-only)."""
    _enabled()
    await authenticate_operator_request(authorization, db, write=False)
    try:
        job = await job_worker.update_draft_and_revalidate(db, job_id, body.draft_yaml)
    except KeyError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return job_worker.serialize_job(job)


@router.post("/rule/job/{job_id}/approve")
async def approve_rule_job(
    job_id: str,
    body: Optional[JobApproveBody] = None,
    authorization: Optional[str] = Header(None),
    db=Depends(get_db),
):
    """Admin approves a reviewed draft job -> commits to RuleCandidate + ResponsePolicy (alert-only)."""
    _enabled()
    actor = await _admin(db, authorization)
    job = await db.get(CveAgentRule, job_id)
    if job is None:
        raise HTTPException(404, "Không tìm thấy job")
    draft_yaml = (body.draft_yaml if body and body.draft_yaml else job.draft_yaml) or ""
    if not draft_yaml.strip():
        raise HTTPException(422, "Job chưa có rule nháp để duyệt")
    citations = (body.citations if body and body.citations else job.source_links) or []

    from app.services.cve_agent.commit import commit_rule, CommitError
    job.status = "approved"
    await db.flush()
    try:
        res = await commit_rule(
            db,
            draft_yaml,
            actor=actor,
            citations=citations,
            job=job,
            allow_without_links=not bool(job.source_cve_id),
        )
    except CommitError as exc:
        await db.rollback()
        raise HTTPException(422, exc.reason)
    await db.refresh(job)
    return {**res, "job": job_worker.serialize_job(job)}


@router.post("/rule/job/{job_id}/reject")
async def reject_rule_job(
    job_id: str,
    authorization: Optional[str] = Header(None),
    db=Depends(get_db),
):
    """Reject a draft job (never writes to detection_rules or response_policies)."""
    _enabled()
    await authenticate_operator_request(authorization, db, write=False)
    job = await db.get(CveAgentRule, job_id)
    if job is None:
        raise HTTPException(404, "Không tìm thấy job")
    if job.status == "active":
        raise HTTPException(422, "Job đã kích hoạt, không thể từ chối")
    job.status = "rejected"
    job.updated_at = job_worker._utcnow()
    await db.commit()
    await db.refresh(job)
    return job_worker.serialize_job(job)
