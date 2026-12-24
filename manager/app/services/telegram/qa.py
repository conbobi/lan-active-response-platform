"""Incident-scoped Telegram Q&A for the admin chat.

PHÂN TÁCH DỮ LIỆU: câu hỏi về sự cố được trả lời bằng Agent C — đúng lõi hỏi–đáp của web
(risk_analyst.answer_question: cây ý định → cache → mô hình CỤC BỘ + cổng kiểm chứng), nên dữ liệu sự cố không rời
máy. Chỉ câu tra CVE/công khai mới sang Agent A (có thể là mô hình đám mây, chỉ nhận dữ liệu CVE công khai và câu
hỏi đã che tên máy/IP). Đường cũ bên dưới (gửi phép chiếu tối thiểu của sự cố cho AI_CHAT_MODEL) chỉ còn chạy khi
đặt rõ AI_ANALYST_FORCE_LOCAL=false.

Legacy note — the original path, answered with AI_CHAT_MODEL (agent A's chat model):

When the admin sends a text message, it is answered about the LATEST incident the bot alerted (the most recent
TelegramSentIncident). Grounding is load_alert_context(...).prompt_data(...) — the SAME vetted, MINIMAL projection
the local triage prompt uses: structured evidence (process chain, flows, facts), never raw logs. So if
AI_CHAT_MODEL is a cloud model (Gemini), only that minimal projection plus the question leave the host — this is a
deliberate, admin-gated exception to the CVE loop's "no incident data to the model" rule, kept as small as possible.
Out-of-scope questions get a short, honest deflection; nothing is invented beyond the incident's own evidence.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Awaitable, Callable, Dict, List, Optional

from sqlalchemy import select

from app.models.incident import Incident
from app.models.telegram import TelegramSentIncident
from app.services.ai.alert_context_projector import load_alert_context
from app.services.cve_agent.model import ModelUnavailable, complete

logger = logging.getLogger("larp.telegram.qa")

Completer = Callable[..., Awaitable[str]]

_SYSTEM = (
    "Bạn là trợ lý SOC của LARP EDR, trả lời qua Telegram cho quản trị viên về MỘT sự cố cụ thể.\n"
    "CHỈ dùng dữ liệu bằng chứng trong phần CONTEXT (JSON) để trả lời. Tuyệt đối không bịa: nếu bằng chứng "
    "không có thì nói rõ 'bằng chứng hiện có chưa cho thấy điều đó', đừng đoán.\n"
    "Định dạng câu trả lời rõ ràng, ngắn gọn bằng tiếng Việt (tối đa 6–8 dòng), dùng đúng 3 ý ngắn bằng gạch đầu dòng `-`:\n"
    "- **Nhận định:** tóm tắt sự cố có thật hay không và bằng chứng chính (tiến trình, kết nối mạng).\n"
    "- **Chi tiết kỹ thuật:** trích lệnh/tiến trình/user/IP nguồn thấy trong bằng chứng, đặt IP, lệnh, PID trong dấu backtick `` `...` ``.\n"
    "- **Đề xuất xử lý:** nêu bước cụ thể (chặn IP nguồn, cô lập máy hoặc quét YARA) và nhắc có thể bấm nút hành động ngay bên dưới.\n"
    "Không vẽ bảng Markdown, không viết đoạn văn dài liền mạch.\n"
    "Nếu câu hỏi KHÔNG liên quan tới sự cố này, chỉ trả lời đúng một câu rằng bạn đang tập trung vào sự cố hiện "
    "tại và mời hỏi về nó."
)

_NO_INCIDENT = ("Hiện chưa có sự cố nào được cảnh báo qua Telegram để phân tích. "
                "Khi có cảnh báo mới, hãy nhắn lại câu hỏi về sự cố đó.")


def _minimal_context(ctx) -> dict:
    """Trim the vetted projection to the few fields an answer needs. No raw logs; cmdline/path length-capped."""
    data = ctx.prompt_data(process_limit=10, flow_limit=6)

    def _proc(p):
        out = {k: p[k] for k in ("pid", "ppid", "name", "parent", "euid", "exec_from", "exited_at") if k in p}
        for k in ("path", "cmdline"):
            if p.get(k):
                out[k] = str(p[k])[:300]
        return out

    def _flow(f):
        return {k: f[k] for k in ("tuple", "direction", "state", "observed_at", "attribution") if k in f}

    return {
        "alert": data.get("alert", {}),
        "processes": [_proc(p) for p in data.get("processes", [])],
        "flows": [_flow(f) for f in data.get("flows", [])],
        "facts": data.get("facts", []),
        "missing": data.get("missing", []),
    }


async def _latest_incident(db) -> Optional[Incident]:
    stmt = (select(Incident)
            .join(TelegramSentIncident, TelegramSentIncident.incident_id == Incident.id)
            .order_by(TelegramSentIncident.sent_at.desc())
            .limit(1))
    return (await db.scalars(stmt)).first()


async def resolve_target_incident(db, incident_id: Optional[str] = None) -> Optional[Incident]:
    if incident_id:
        inc = await db.get(Incident, incident_id)
        if inc is not None:
            return inc
    return await _latest_incident(db)


def _fallback(context: dict, inc_id: str) -> str:
    """Grounded summary used only when the model can't be reached — reads evidence, never fabricates."""
    alert = context.get("alert", {}) or {}
    procs = context.get("processes", []) or []
    lines = [f"- **Sự cố `{inc_id}`:** {alert.get('title') or alert.get('classification') or 'chưa có tiêu đề'}."]
    chain = " -> ".join(str(p.get("name")) for p in procs if p.get("name"))
    if chain:
        lines.append(f"- **Chuỗi tiến trình:** `{chain}`")
    cmds = [str(p.get("cmdline")) for p in procs if p.get("cmdline")]
    if cmds:
        lines.append("- **Lệnh đáng ngờ:** " + "; ".join(f"`{c}`" for c in cmds[:3]))
    lines.append("- **Lưu ý:** Mô hình AI tạm thời không phản hồi — đây là tóm tắt trực tiếp từ bằng chứng. "
                 "Bạn có thể bấm **Chặn IP** hoặc **Lệnh Agent** ngay bên dưới.")
    return "\n".join(lines)


async def answer_incident_question(session_factory, question: str, *,
                                   incident_id: Optional[str] = None,
                                   completer: Optional[Completer] = None) -> str:
    """Answer the admin's question about a specific or latest alerted incident, grounded and minimal to the model.

    While Agent C is kept on-host (the default) the answer comes from the local Q&A core, never from the chat
    model: incident data does not leave the machine. An injected ``completer`` (tests) keeps the original path."""
    question = (question or "").strip()[:500]
    if completer is None and _analyst_is_local():
        async with session_factory() as db:
            incident = await resolve_target_incident(db, incident_id)
        if incident is None:
            return _NO_INCIDENT
        return phone_answer(await ask_agent_c(session_factory, question, incident_id=incident.id))
    async with session_factory() as db:
        incident = await resolve_target_incident(db, incident_id)
        if incident is None:
            return _NO_INCIDENT
        inc_id = incident.id
        try:
            context = _minimal_context(await load_alert_context(db, incident))
        except Exception:  # noqa: BLE001 - a projection hiccup must not break the Telegram loop
            logger.exception("Telegram QA: context projection failed for %s", inc_id)
            context = {"alert": {"title": getattr(incident, "title", None), "id": inc_id},
                       "processes": [], "flows": [], "facts": [], "missing": ["context_projection_failed"]}
    payload = json.dumps(context, ensure_ascii=False, default=str)[:4000]
    messages = [
        {"role": "system", "content": _SYSTEM},
        {"role": "user", "content": f"CONTEXT (sự cố {inc_id}):\n{payload}\n\nCÂU HỎI: {question}"},
    ]
    runner = completer or complete
    try:
        answer = await runner(messages)
    except ModelUnavailable as exc:
        logger.warning("Telegram QA: model unavailable: %s", type(exc).__name__)
        return _fallback(context, inc_id)
    except Exception:  # noqa: BLE001
        logger.exception("Telegram QA: unexpected model error")
        return _fallback(context, inc_id)
    answer = (answer or "").strip()
    return answer[:3500] if answer else _fallback(context, inc_id)


# ── Agent C trên Telegram (PHẦN 4): cùng lõi với web, chạy cục bộ ────────────────────────────────────────────────

ACTOR = "telegram:admin"
ANALYZE_QUESTION = "Sự cố này là gì? Nó nguy hiểm cỡ nào? Giờ tôi nên làm gì?"
PHONE_LIMIT = 1500            # một màn hình điện thoại; thẻ dài hơn được cắt ở ranh giới câu
_SECTIONS = (("plain.what", "🧭 <b>Chuyện gì đang xảy ra</b>"), ("plain.severity", "⚠️ <b>Nguy hiểm cỡ nào</b>"),
             ("plain.entry", "🚪 <b>Vào bằng đường nào</b>"), ("plain.next_steps", "🛠 <b>Nên làm gì</b>"))
_ACT_HERE = "Bấm 🚫 Chặn IP hoặc ⚡ Lệnh Agent ngay bên dưới; hành động chỉ chạy khi bạn bấm xác nhận."
_FAILED = ("Trợ lý chưa trả lời được câu này (lỗi khi đọc dữ liệu sự cố). Bạn thử hỏi lại, hoặc mở sự cố trên web "
           "để xem bằng chứng.")
# Nút của cây ý định không nói về sự cố đang mở: câu như vậy có thể thuộc về Agent A hoặc cần hỏi lại.
_NOT_ABOUT_INCIDENT = {"plain.scope", "plain.clarify", "general", "meta.clarify"}


def _analyst_is_local() -> bool:
    from app.services.ai.risk_analyst import analyst_force_local
    return analyst_force_local()


async def ask_agent_c(session_factory, question: str, *, incident_id: str) -> Optional[Dict[str, Any]]:
    """Hỏi Agent C về một sự cố bằng CHÍNH lõi hỏi–đáp của web. Trả kết quả có cấu trúc (hoặc None khi lỗi).

    Lượt hỏi được ghi như mọi lượt hỏi trên web (bảng run + nhật ký hỏi–đáp), người hỏi là "telegram:admin"."""
    from app.services.ai import risk_analyst as RA
    from app.services.ai.alert_context_projector import evidence_version
    from app.services.ai.decision_trace import trace_broker

    question = (question or "").strip()[:500]
    try:
        async with session_factory() as db:
            incident = await db.get(Incident, incident_id)
            if incident is None:
                return None
            model = RA.analyst_run_model()
            run = await trace_broker.create_task_run(
                db, task_type="risk_question", requested_by=ACTOR, incident_id=incident.id,
                agent_id=incident.agent_id, question=question, model_name=model,
                evidence_version=evidence_version(incident))
            await db.commit()
            run_id = run.id
        return await RA.answer_question(run_id, incident_id, question, session_factory=session_factory, model=model,
                                        requested_by=ACTOR)
    except Exception:  # noqa: BLE001 - the bot loop must survive any failure of one answer
        logger.exception("Telegram QA: Agent C failed for %s", incident_id)
        return None


def _sentence_text(sentence: Dict[str, Any]) -> str:
    """Một câu của câu trả lời, viết cho màn hình điện thoại: các bước xuống dòng, chỗ thao tác là nút Telegram."""
    if sentence.get("hint") == "where_to_act":
        return _ACT_HERE
    steps = sentence.get("steps") or []
    if steps:
        return "Nên làm theo thứ tự:\n" + "\n".join(f"{i}. {step}" for i, step in enumerate(steps, 1))
    return str(sentence.get("text") or "").strip()


def _fit(text: str, limit: int = PHONE_LIMIT) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit]
    stop = cut.rfind("\n")                         # prefer a whole line (a numbered item is never cut after "4.")
    if stop <= limit // 2:
        stop = max(cut.rfind(". "), cut.rfind("; "))
    return (cut[:stop + 1] if stop > limit // 2 else cut).rstrip() + "\n… (còn nữa — xem đầy đủ trên web)"


def phone_answer(result: Optional[Dict[str, Any]]) -> str:
    """Câu trả lời của Agent C cho một câu hỏi tự do: bám câu hỏi, ngắn gọn, có dấu."""
    if not result:
        return _FAILED
    sentences = result.get("conclusion_sentences") or []
    if not sentences:
        return _fit(str(result.get("conclusion") or "").strip()) or _FAILED
    blocks: List[str] = []
    previous = None
    for sentence in sentences:
        text = _sentence_text(sentence)
        if not text:
            continue
        same = previous is not None and sentence.get("intent") == previous and "\n" not in text \
            and "\n" not in blocks[-1]
        if same:
            blocks[-1] += " " + text
        else:
            blocks.append(text)
        previous = sentence.get("intent")
    return _fit("\n\n".join(blocks))


def analysis_brief(result: Optional[Dict[str, Any]]) -> str:
    """Thẻ "Phân tích": đang bị tấn công kiểu gì, nguy hiểm cỡ nào, nên làm gì — mỗi phần một tiêu đề."""
    if not result:
        return _FAILED
    sentences = result.get("conclusion_sentences") or []
    by_node: Dict[str, List[str]] = {}
    for sentence in sentences:
        text = _sentence_text(sentence)
        if text:
            by_node.setdefault(str(sentence.get("intent") or ""), []).append(text)
    parts = []
    for node, title in _SECTIONS:
        if by_node.get(node):
            body = "\n".join(by_node[node]) if node == "plain.next_steps" else " ".join(by_node[node])
            parts.append(f"{title}\n{body}")
    if not parts:                       # the plain branch is off or nothing matched: the answer as it is
        return phone_answer(result)
    return _fit("\n\n".join(parts), 2600)


async def decide_route(db, question: str, *, has_incident: bool) -> Dict[str, Any]:
    """Câu hỏi thuộc về ai: {"to": "incident"} (Agent C, cục bộ) hay {"to": "cve"} (Agent A, dữ liệu công khai),
    {"to": "rule"} (soạn luật chỉ có trên web) hoặc {"to": "none"} (không có sự cố để hỏi)."""
    from app.services.ai.question_intent import classify
    from app.services.cve_agent import agent as cve_agent
    from app.services.cve_agent import intent as CI

    question = (question or "").strip()[:500]
    if CI.wants_rule(question):
        return {"to": "rule", "why": CI.RULE}
    if CI.CVE_RE.search(question):
        return {"to": "cve", "why": "cve_id"}
    own = [n for n in classify(question).nodes if n not in _NOT_ABOUT_INCIDENT]
    if own and has_incident:
        return {"to": "incident", "why": "incident_nodes"}
    routed = await cve_agent.route(db, question)          # {} while the CVE intent router is off
    kind = routed.get("intent")
    if kind == CI.RULE:
        return {"to": "rule", "why": kind}
    if kind == CI.INCIDENT_SCOPE:              # a question about "this incident": Agent C, or nothing to ask about
        return {"to": "incident" if has_incident else "none", "why": kind}
    if kind in CI.ENVIRONMENT_KINDS or kind in (CI.CVE_LOOKUP, CI.PRODUCT_LOOKUP, CI.KEV_LOOKUP, CI.RECENT_LOOKUP):
        if kind == CI.PRODUCT_LOOKUP and routed.get("ev") and has_incident:
            return {"to": "incident", "why": "weak_product_match"}   # hỏi lại trong ngữ cảnh sự cố
        return {"to": "cve", "why": kind}
    return {"to": "incident" if has_incident else "none", "why": kind or "default"}


RULE_ON_WEB = ("Soạn luật phát hiện được làm trên web để bạn xem bản nháp và kết quả kiểm định trước khi bật: mở "
               "trang “Soạn luật bằng AI”, hoặc hỏi “Tạo luật cho CVE-…” trong Trợ lý CVE. Bot Telegram không tự "
               "tạo hay bật luật.")


async def answer_public_question(session_factory, question: str, *, completer: Optional[Completer] = None) -> str:
    """Agent A trên Telegram: tra CVE/KEV công khai hoặc câu về môi trường (tính bằng mã từ dữ liệu của hệ thống).

    Mô hình (có thể là đám mây) chỉ nhận câu hỏi đã che tên máy/IP và dữ liệu CVE công khai — như khung chat web."""
    from app.core.config import settings
    from app.services.cve_agent import agent as cve_agent

    question = (question or "").strip()[:500]
    async with session_factory() as db:
        ev = await cve_agent.gather_evidence(db, question)
    if ev.get("answer"):                                   # built by code: environment answer or a clarifying question
        text = str(ev["answer"])
    elif not ev.get("rows"):
        text = ev.get("fallback") or "Chưa tìm thấy CVE/KEV khớp trong dữ liệu đã tải."
    else:
        from app.routers.v1.cve_agent_router import CHAT_SYSTEM, CHAT_SYSTEM_PLAIN
        system = CHAT_SYSTEM_PLAIN if settings.AI_CVE_INTENT_ROUTER_ENABLED else CHAT_SYSTEM
        asked = ev.get("public_question") or cve_agent.public_question(question)
        shown = ev.get("public_note", "")
        messages = [{"role": "system", "content": system + "\nTrả lời ngắn cho màn hình điện thoại: tối đa 8 dòng."},
                    {"role": "user", "content": f"Câu hỏi: {asked}\n\nDỮ LIỆU công cụ (JSON — chỉ dùng cái này, "
                     f"không thêm CVE/URL nào khác):\n{ev['grounding']}"
                     + (f"\n\nĐã hiển thị cho người dùng, không lặp lại: {shown}" if shown else "")}]
        try:
            text = (await (completer or complete)(messages) or "").strip()
        except ModelUnavailable as exc:
            logger.warning("Telegram CVE answer: model unavailable: %s", type(exc).__name__)
            text = ""
        except Exception:  # noqa: BLE001
            logger.exception("Telegram CVE answer: unexpected model error")
            text = ""
        text = text or cve_agent._grounded_summary(ev["observations"])
        if ev.get("note"):
            text = f"{ev['note']}\n\n{text}"
    links = [c if isinstance(c, str) else (c or {}).get("url") for c in (ev.get("citations") or [])]
    links = [link for link in links if link]
    text = _fit(text, 2600)
    if links:
        text += "\n\nNguồn: " + " · ".join(dict.fromkeys(links[:3]))
    return text
