"""Incident-scoped Telegram Q&A for the admin chat, answered with AI_CHAT_MODEL (agent A's chat model).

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
from typing import Awaitable, Callable, Optional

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
    """Answer the admin's question about a specific or latest alerted incident, grounded and minimal to the model."""
    question = (question or "").strip()[:500]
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
