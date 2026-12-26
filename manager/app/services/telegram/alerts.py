"""Alert composition + interactive button handling + SOC slash commands.

New-incident alerts are found by polling the DB (decoupled from the WebSocket ingest loop, so a slow Telegram
call never blocks agent telemetry). All buttons invoke the Manager's existing capabilities IN-PROCESS:

  • Phân tích AI  -> reads stored triage AIAnalysis and renders structured Telegram HTML.
  • Chặn IP       -> asks admin to confirm; Xác nhận runs access_control.request_block() + approve_block().
  • Hỏi nhanh AI  -> offers 1-tap SOC questions (or free-text chat) grounded on incident evidence.
  • Lệnh Agent    -> real Agent operations: Isolate / Unisolate (with confirmation via ResponseActionService),
                     YARA scan (yara_scan), Package Inventory refresh (collect_package_inventory), Live Status.
  • Slash Menu    -> /menu, /status, /incidents, /agents, /blocks, /help.

Only presses/messages whose chat id equals TELEGRAM_ADMIN_CHAT_ID are acted on; anything else is ignored.
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select

from app.models.agent import Agent
from app.models.ai_analysis import AIAnalysis
from app.models.incident import Incident
from app.models.ip_block import IpBlock
from app.models.telegram import TelegramRuntime, TelegramSentIncident
from app.schemas.command import CommandCreate
from app.schemas.enums import IncidentSeverity, IncidentStatus
from app.services.agent.command_service import CommandService
from app.services.response import access_control as ac
from app.services.response.response_action_service import ResponseActionService
from app.services.telegram.bot import TelegramBot
from app.services.telegram.formatting import (
    esc,
    format_alert_card,
    format_analysis_card,
    format_help_card,
    format_incident_brief,
    format_qa_card,
    format_status_card,
    severity_badge,
)
from app.core.config import settings
from app.services.telegram import qa as tqa
from app.services.telegram.qa import answer_incident_question, resolve_target_incident

logger = logging.getLogger("larp.telegram")

MAX_BATCH = 5  # cap alerts sent per poll so a backlog trickles instead of blasting
_ACTOR = "telegram:admin"
APPROVAL_SOURCE = "Telegram (admin)"      # nguồn duyệt ghi trong nhật ký chặn và hiện lại trên web
# Sau khi gửi lệnh chặn, bot chờ máy trạm xác nhận tối đa ngần này giây rồi nhắn kết quả thật (0 = không chờ).
BLOCK_OUTCOME_WAIT_SECONDS = 45.0
BLOCK_OUTCOME_POLL_SECONDS = 2.0
RELATED_WINDOW = timedelta(minutes=10)     # sự cố "liên quan" = cùng máy, cách sự cố đang xem không quá ngần này
RELATED_MAX = 3                            # số địa chỉ gợi ý tối đa trong một tin
_background: set = set()                   # giữ tham chiếu để tác vụ chờ kết quả không bị thu hồi giữa chừng
# Câu trả lời chưa xong sau ngần này giây (mô hình cục bộ chạy CPU) thì bot nhắn "đang phân tích…" và gửi kết quả sau.
INTERIM_AFTER_SECONDS = 2.5
_DIVIDER = "━━━━━━━━━━━━━━━━━━━━"

BOT_COMMANDS: List[Dict[str, str]] = [
    {"command": "menu", "description": "Mở bảng điều khiển nhanh LARP SOC"},
    {"command": "status", "description": "Tổng quan Agent, sự cố và IP đang chặn"},
    {"command": "incidents", "description": "Danh sách sự cố đang mở gần nhất"},
    {"command": "agents", "description": "Trạng thái máy trạm & tài nguyên"},
    {"command": "blocks", "description": "Xem & gỡ các IP đang bị chặn"},
    {"command": "help", "description": "Hướng dẫn sử dụng bot & hỏi đáp AI"},
]

_QUICK_QUESTIONS: Dict[str, tuple[str, str]] = {
    "q1": ("❓ Sự cố có thật không?", "Sự cố này là gì, có phải tấn công thật không và bằng chứng chính là gì?"),
    "q2": ("💻 Hacker chạy lệnh gì?", "Kẻ tấn công đã chạy lệnh gì, tiến trình nào và chiếm quyền user/uid nào?"),
    "q3": ("🛡️ Nên xử lý thế nào?", "Tôi nên xử lý sự cố này theo thứ tự các bước nào để an toàn nhất?"),
    "q4": ("🌐 IP & kết nối mạng", "Kiểm tra các kết nối mạng và địa chỉ IP nguồn liên quan sự cố này."),
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _esc(value: Any) -> str:
    return esc(value)


# ── Inline Keyboards ─────────────────────────────────────────────────────────────────────────────

# Bộ câu hỏi nhanh khi Telegram dùng Agent C: bốn ý quản trị viên hay hỏi nhất, đều được trả lời ngay từ bằng chứng
# (không phải chờ mô hình). Cùng mã nút q1–q4 với bộ cũ.
_QUICK_QUESTIONS_PLAIN: Dict[str, tuple[str, str]] = {
    "q1": ("❓ Sự cố này là gì?", "Sự cố này là gì?"),
    "q2": ("⚠️ Nguy hiểm cỡ nào?", "Nó nguy hiểm cỡ nào?"),
    "q3": ("🛡️ Nên làm gì?", "Giờ tôi nên làm gì?"),
    "q4": ("🚪 Vào bằng đường nào?", "Kẻ tấn công vào bằng đường nào?"),
}


def _quick_questions() -> Dict[str, tuple[str, str]]:
    return _QUICK_QUESTIONS_PLAIN if settings.TELEGRAM_AGENT_C_ENABLED else _QUICK_QUESTIONS


def keyboard(incident_id: str) -> Dict[str, Any]:
    """Primary alert keyboard. Row 0 keeps [a:{id}, b:{id}] for compatibility."""
    return {
        "inline_keyboard": [
            [
                {"text": "🔍 Phân tích AI", "callback_data": f"a:{incident_id}"},
                {"text": "🚫 Chặn IP", "callback_data": f"b:{incident_id}"},
            ],
            [
                {"text": "💬 Hỏi nhanh AI", "callback_data": f"qm:{incident_id}"},
                {"text": "⚡ Lệnh Agent", "callback_data": f"cm:{incident_id}"},
            ],
        ]
    }


def qa_menu_keyboard(incident_id: str) -> Dict[str, Any]:
    return {
        "inline_keyboard": [
            [
                {"text": _quick_questions()["q1"][0], "callback_data": f"q1:{incident_id}"},
                {"text": _quick_questions()["q2"][0], "callback_data": f"q2:{incident_id}"},
            ],
            [
                {"text": _quick_questions()["q3"][0], "callback_data": f"q3:{incident_id}"},
                {"text": _quick_questions()["q4"][0], "callback_data": f"q4:{incident_id}"},
            ],
            [
                {"text": "🚫 Chặn IP", "callback_data": f"b:{incident_id}"},
                {"text": "⚡ Lệnh Agent", "callback_data": f"cm:{incident_id}"},
            ],
        ]
    }


def qa_followup_keyboard(incident_id: Optional[str]) -> Dict[str, Any]:
    if not incident_id:
        return main_menu_keyboard()
    return {
        "inline_keyboard": [
            [
                {"text": "💬 Hỏi câu khác", "callback_data": f"qm:{incident_id}"},
                {"text": "🔍 Phân tích AI", "callback_data": f"a:{incident_id}"},
            ],
            [
                {"text": "🚫 Chặn IP", "callback_data": f"b:{incident_id}"},
                {"text": "⚡ Lệnh Agent", "callback_data": f"cm:{incident_id}"},
            ],
        ]
    }


def agent_cmd_keyboard(incident_id: str, *, is_isolated: bool = False, agent_id: str = "") -> Dict[str, Any]:
    rows = [
        [
            {"text": "🧪 Quét YARA", "callback_data": f"yara:{incident_id}"},
            {"text": "📦 Cập nhật gói CVE", "callback_data": f"inv:{incident_id}"},
        ],
        [
            {"text": "📊 Trạng thái máy", "callback_data": f"ast:{incident_id}"},
            {"text": "🚫 Chặn IP", "callback_data": f"b:{incident_id}"},
        ],
    ]
    if is_isolated and agent_id:
        rows.append([{"text": "🔓 Gỡ cô lập máy", "callback_data": f"uiso:{agent_id[:50]}"}])
    else:
        rows.append([{"text": "🔒 Cô lập máy (Isolate)", "callback_data": f"iso:{incident_id}"}])
    return {"inline_keyboard": rows}


def confirm_block_keyboard(incident_id: str, ip: str) -> Dict[str, Any]:
    """Two buttons shown after 'Chặn IP': confirm (runs the real block) or cancel. callback_data stays <64 bytes."""
    return {
        "inline_keyboard": [[
            {"text": f"✅ Xác nhận chặn {ip}", "callback_data": f"bc:{incident_id}"},
            {"text": "✖️ Hủy", "callback_data": f"bx:{incident_id}"},
        ]]
    }


def confirm_isolate_keyboard(incident_id: str, agent_label: str) -> Dict[str, Any]:
    return {
        "inline_keyboard": [[
            {"text": f"✅ Xác nhận cô lập {agent_label[:20]}", "callback_data": f"isoc:{incident_id}"},
            {"text": "✖️ Hủy", "callback_data": f"isox:{incident_id}"},
        ]]
    }


def unblock_keyboard(block_id: str) -> Dict[str, Any]:
    return {"inline_keyboard": [[{"text": "♻️ Gỡ chặn", "callback_data": f"u:{block_id}"}]]}


def unisolate_keyboard(agent_id: str) -> Dict[str, Any]:
    return {"inline_keyboard": [[{"text": "🔓 Gỡ cô lập máy", "callback_data": f"uiso:{agent_id[:50]}"}]]}


def main_menu_keyboard() -> Dict[str, Any]:
    return {
        "inline_keyboard": [
            [
                {"text": "📊 Tổng quan SOC", "callback_data": "m:status"},
                {"text": "🚨 Sự cố đang mở", "callback_data": "m:incidents"},
            ],
            [
                {"text": "🖥️ Máy trạm", "callback_data": "m:agents"},
                {"text": "🚫 IP đang chặn", "callback_data": "m:blocks"},
            ],
            [
                {"text": "💬 Hỏi AI sự cố mới nhất", "callback_data": "m:qa"},
                {"text": "❓ Hướng dẫn", "callback_data": "m:help"},
            ],
        ]
    }


# ── Formatting helpers ───────────────────────────────────────────────────────────────────────────

async def _primary_source_ip(db, incident: Incident) -> Optional[str]:
    """The IP the Detection Engine attributed to this incident (first allowed one), via existing logic."""
    try:
        items = await ac.suggestions(db, incident)
    except Exception:  # noqa: BLE001 - suggestion failure must not stop the alert
        return None
    allowed = [i for i in items if i.get("allowed") and i.get("ip")]
    pool = allowed or [i for i in items if i.get("ip")]
    return pool[0]["ip"] if pool else None


def _plain_kind(title: Optional[str]) -> Optional[str]:
    """Loại tấn công bằng lời dễ hiểu, suy từ tên sự cố (bảng tra cố định, không dùng mô hình)."""
    from app.services.ai import plain_language as PL
    return PL.incident_kind(title)


def alert_text(incident: Incident, source_ip: Optional[str]) -> str:
    when = ""
    if getattr(incident, "created_at", None):
        try:
            when = incident.created_at.strftime("%H:%M:%S %d/%m")
        except Exception:  # noqa: BLE001
            when = ""
    return format_alert_card(
        incident_id=incident.id,
        title=incident.title,
        severity=incident.severity,
        agent_id=incident.agent_id,
        risk_score=float(incident.risk_score or 0),
        source_ip=source_ip,
        created_at_str=when,
        plain=_plain_kind(incident.title) if settings.TELEGRAM_AGENT_C_ENABLED else None,
    )


# ── New-incident alerts ────────────────────────────────────────────────────────────────────────────

async def _runtime(db) -> TelegramRuntime:
    rt = await db.get(TelegramRuntime, 1)
    if rt is None:
        rt = TelegramRuntime(id=1, update_offset=0, alert_since=_now())
        db.add(rt)
        await db.flush()
    elif rt.alert_since is None:
        rt.alert_since = _now()
        await db.flush()
    return rt


async def send_new_incident_alerts(session_factory, bot: TelegramBot, admin_chat_id: str) -> int:
    """Announce incidents created at/after the cutoff that have not been sent yet. Returns count sent."""
    sent_count = 0
    async with session_factory() as db:
        rt = await _runtime(db)
        since = rt.alert_since
        sent_subq = select(TelegramSentIncident.incident_id)
        stmt = (select(Incident)
                .where(Incident.created_at >= since, Incident.id.not_in(sent_subq))
                .order_by(Incident.created_at.asc())
                .limit(MAX_BATCH))
        incidents = list((await db.scalars(stmt)).all())
        await db.commit()  # persist the runtime row (cutoff) even when there is nothing to send

    for incident in incidents:
        async with session_factory() as db:
            inc = await db.get(Incident, incident.id)
            if inc is None:
                continue
            source_ip = await _primary_source_ip(db, inc)
            text = alert_text(inc, source_ip)
        message_id = await bot.send_message(admin_chat_id, text, reply_markup=keyboard(incident.id))
        if message_id is None:
            logger.warning("Telegram alert not delivered for %s; will retry next poll", incident.id)
            continue  # do not mark sent -> retried next poll
        async with session_factory() as db:
            if await db.get(TelegramSentIncident, incident.id) is None:
                db.add(TelegramSentIncident(incident_id=incident.id, sent_at=_now(), message_id=message_id))
                await db.commit()
        sent_count += 1
    return sent_count


# ── Button & Command Handlers ────────────────────────────────────────────────────────────────────

def _callback_chat_id(cq: Dict[str, Any]) -> Optional[str]:
    msg = cq.get("message") or {}
    chat_id = (msg.get("chat") or {}).get("id")
    if chat_id is None:
        chat_id = (cq.get("from") or {}).get("id")
    return None if chat_id is None else str(chat_id)


async def _analysis_text(db, incident: Incident) -> str:
    stmt = (select(AIAnalysis)
            .where(AIAnalysis.incident_id == incident.id, AIAnalysis.analysis_type == "triage")
            .order_by(AIAnalysis.created_at.desc())
            .limit(1))
    a = (await db.scalars(stmt)).first()
    if a is None:
        return (
            f"🔍 <b>Phân tích AI</b> · <code>{_esc(incident.id)}</code>\n"
            f"{_DIVIDER}\n"
            "Chưa có kết quả AI Triage cho sự cố này (có thể đang chạy nền).\n"
            "Bạn có thể bấm <b>💬 Hỏi nhanh AI</b> bên dưới hoặc mở Dashboard để xem chi tiết."
        )
    techniques = a.mitre_techniques or []
    labels = []
    for t in techniques[:5]:
        if isinstance(t, dict):
            tid = t.get("id") or t.get("technique_id") or t.get("name") or ""
            if tid:
                labels.append(str(tid))
        elif isinstance(t, str) and t.strip():
            labels.append(t.strip())
    return format_analysis_card(
        incident_id=incident.id,
        incident_title=incident.title,
        summary=a.summary,
        root_cause=a.root_cause,
        mitre_labels=labels,
        confidence=a.confidence,
        model_name=a.model_name,
    )


def _spawn(coro) -> None:
    task = asyncio.get_running_loop().create_task(coro)
    _background.add(task)
    task.add_done_callback(_background.discard)


async def _deliver(bot, admin_chat_id, work, send, *, interim: str) -> None:
    """Chạy ``work`` (một lượt trả lời). Xong nhanh thì gửi luôn; chậm thì nhắn ``interim`` rồi gửi kết quả sau, ở
    nền — vòng nhận tin của bot không bị giữ, admin vẫn bấm được Chặn IP trong lúc chờ."""
    async def safe():
        try:
            return await work()
        except Exception:  # noqa: BLE001 - một câu trả lời lỗi không được làm hỏng bot
            logger.exception("Telegram: lượt trả lời bị lỗi")
            return None

    task = asyncio.ensure_future(safe())
    done, _pending = await asyncio.wait({task}, timeout=INTERIM_AFTER_SECONDS)
    if done:
        await send(task.result())
        return
    await bot.send_message(admin_chat_id, interim)

    async def later():
        try:
            await send(await task)
        except Exception:  # noqa: BLE001
            logger.exception("Telegram: không gửi được kết quả phân tích")

    _spawn(later())


def _interim_text(incident_id: Optional[str]) -> str:
    about = f" sự cố <code>{_esc(incident_id)}</code>" if incident_id else ""
    return (f"⏳ <b>Đang phân tích{about}…</b>\n"
            "Câu này cần trợ lý chạy tại chỗ suy luận (dữ liệu sự cố không rời máy) nên có thể mất vài phút. "
            "Tôi sẽ nhắn kết quả ngay khi xong; trong lúc chờ bạn vẫn bấm được các nút trên cảnh báo.")


async def _handle_analyze(session_factory, bot, cq, admin_chat_id, incident_id) -> None:
    async with session_factory() as db:
        incident = await db.get(Incident, incident_id)
        if incident is None:
            await bot.answer_callback(cq["id"], "Không tìm thấy sự cố", show_alert=True)
            return
        title = incident.title
        text = None if settings.TELEGRAM_AGENT_C_ENABLED else await _analysis_text(db, incident)
    if text is not None:                       # cờ tắt: thẻ cũ, đọc bản triage đã lưu
        await bot.answer_callback(cq["id"], "Đã gửi phân tích AI")
        await bot.send_message(admin_chat_id, text, reply_markup=qa_followup_keyboard(incident_id))
        return
    # Agent C (cục bộ) phân tích đúng sự cố này: đang bị tấn công kiểu gì, nguy hiểm cỡ nào, nên làm gì.
    await bot.answer_callback(cq["id"], "Đang phân tích sự cố…")
    await bot.send_chat_action(admin_chat_id, "typing")

    async def send(result):
        card = format_incident_brief(incident_id=incident_id, incident_title=title,
                                     body=tqa.analysis_brief(result))
        await bot.send_message(admin_chat_id, card, reply_markup=qa_followup_keyboard(incident_id))

    await _deliver(bot, admin_chat_id,
                   lambda: tqa.ask_agent_c(session_factory, tqa.ANALYZE_QUESTION, incident_id=incident_id),
                   send, interim=_interim_text(incident_id))


async def _handle_qa_menu(session_factory, bot, cq, admin_chat_id, incident_id) -> None:
    async with session_factory() as db:
        incident = await resolve_target_incident(db, incident_id if incident_id != "latest" else None)
    if incident is None:
        await bot.answer_callback(cq["id"], "Chưa có sự cố nào để hỏi", show_alert=True)
        await bot.send_message(admin_chat_id, "ℹ️ Hiện chưa có sự cố nào được cảnh báo để hỏi đáp AI.", reply_markup=main_menu_keyboard())
        return
    await bot.answer_callback(cq["id"], "Chọn câu hỏi nhanh")
    text = (
        f"💬 <b>Hỏi nhanh AI về sự cố</b> · <code>{_esc(incident.id)}</code>\n"
        f"{_DIVIDER}\n"
        f"📌 <b>{_esc(incident.title)}</b>\n\n"
        "Chọn 1 câu hỏi gợi ý bên dưới, hoặc <b>nhắn trực tiếp câu hỏi bất kỳ</b> vào khung chat."
    )
    await bot.send_message(admin_chat_id, text, reply_markup=qa_menu_keyboard(incident.id))


async def _handle_quick_question(session_factory, bot, cq, admin_chat_id, action: str, incident_id: str) -> None:
    label, prompt = _quick_questions()[action]
    await bot.answer_callback(cq["id"], f"Đang hỏi AI: {label}")
    await bot.send_chat_action(admin_chat_id, "typing")
    async with session_factory() as db:
        incident = await resolve_target_incident(db, incident_id)
        inc_id = incident.id if incident else None
        inc_title = incident.title if incident else None
    if settings.TELEGRAM_AGENT_C_ENABLED and inc_id:
        async def send(result):
            card = format_qa_card(question=prompt, answer=tqa.phone_answer(result), incident_id=inc_id,
                                  incident_title=inc_title)
            await bot.send_message(admin_chat_id, card, reply_markup=qa_followup_keyboard(inc_id))

        await _deliver(bot, admin_chat_id, lambda: tqa.ask_agent_c(session_factory, prompt, incident_id=inc_id),
                       send, interim=_interim_text(inc_id))
        return
    answer = await answer_incident_question(session_factory, prompt, incident_id=inc_id)
    card = format_qa_card(question=prompt, answer=answer, incident_id=inc_id, incident_title=inc_title)
    await bot.send_message(admin_chat_id, card, reply_markup=qa_followup_keyboard(inc_id))


async def _handle_cmd_menu(session_factory, bot, cq, admin_chat_id, incident_id: str) -> None:
    async with session_factory() as db:
        incident = await db.get(Incident, incident_id)
        if incident is None:
            await bot.answer_callback(cq["id"], "Không tìm thấy sự cố", show_alert=True)
            return
        agent = await db.get(Agent, incident.agent_id) if incident.agent_id else None
    if agent is None:
        await bot.answer_callback(cq["id"], "Sự cố chưa gắn máy trạm", show_alert=True)
        return
    status_val = getattr(agent.status, "value", str(agent.status))
    is_isolated = str(status_val).lower() == "isolated"
    is_online = ac.online(agent.id)
    await bot.answer_callback(cq["id"], f"Bảng lệnh Agent {agent.hostname or agent.id}")
    text = (
        f"⚡ <b>Điều khiển Agent</b> · <code>{_esc(agent.hostname or agent.id)}</code>\n"
        f"{_DIVIDER}\n"
        f"• <b>Kết nối:</b> {'🟢 Online' if is_online else '⚪ Offline'}\n"
        f"• <b>IP nội bộ:</b> <code>{_esc(agent.ip_address or '—')}</code>\n"
        f"• <b>Trạng thái:</b> <code>{_esc(status_val)}</code>\n"
        f"• <b>Sự cố liên quan:</b> <code>{_esc(incident.id)}</code>\n\n"
        "<i>Chọn thao tác muốn gửi tới Agent (các lệnh có rủi ro sẽ yêu cầu xác nhận trước):</i>"
    )
    await bot.send_message(
        admin_chat_id,
        text,
        reply_markup=agent_cmd_keyboard(incident.id, is_isolated=is_isolated, agent_id=agent.id),
    )


async def _handle_agent_status(session_factory, bot, cq, admin_chat_id, incident_id: str) -> None:
    async with session_factory() as db:
        incident = await db.get(Incident, incident_id)
        if incident is None or not incident.agent_id:
            await bot.answer_callback(cq["id"], "Không tìm thấy máy trạm", show_alert=True)
            return
        agent = await db.get(Agent, incident.agent_id)
        if agent is None:
            await bot.answer_callback(cq["id"], "Không tìm thấy máy trạm", show_alert=True)
            return
        open_inc = await db.scalar(
            select(func.count()).select_from(Incident).where(
                Incident.agent_id == agent.id,
                Incident.status == IncidentStatus.OPEN,
            )
        ) or 0
        active_blk = await db.scalar(
            select(func.count()).select_from(IpBlock).where(
                IpBlock.agent_id == agent.id,
                IpBlock.effective_state == "BLOCKED",
            )
        ) or 0
    is_online = ac.online(agent.id)
    status_val = getattr(agent.status, "value", str(agent.status))
    cpu = f"{agent.cpu_usage:.1f}%" if getattr(agent, "cpu_usage", None) is not None else "—"
    ram = f"{agent.ram_usage:.1f}%" if getattr(agent, "ram_usage", None) is not None else "—"
    disk = f"{agent.disk_usage:.1f}%" if getattr(agent, "disk_usage", None) is not None else "—"
    await bot.answer_callback(cq["id"], "Đã tải trạng thái Agent")
    text = (
        f"📊 <b>Trạng thái máy trạm</b> · <code>{_esc(agent.hostname or agent.id)}</code>\n"
        f"{_DIVIDER}\n"
        f"• <b>Kết nối:</b> {'🟢 Online' if is_online else '⚪ Offline'}\n"
        f"• <b>Trạng thái:</b> <code>{_esc(status_val)}</code>\n"
        f"• <b>Địa chỉ IP:</b> <code>{_esc(agent.ip_address or '—')}</code>\n"
        f"• <b>Tài nguyên:</b> CPU <code>{cpu}</code> · RAM <code>{ram}</code> · Disk <code>{disk}</code>\n"
        f"• <b>Sự cố đang mở:</b> <b>{open_inc}</b> · <b>IP đang chặn:</b> <b>{active_blk}</b>"
    )
    await bot.send_message(
        admin_chat_id,
        text,
        reply_markup=agent_cmd_keyboard(incident_id, is_isolated=str(status_val).lower() == "isolated", agent_id=agent.id),
    )


async def _handle_safe_agent_command(
    session_factory, bot, cq, admin_chat_id, incident_id: str, *, action: str, title: str, payload: Dict[str, Any]
) -> None:
    """Dispatch a read-only / non-destructive command (yara_scan, collect_package_inventory) via CommandService."""
    async with session_factory() as db:
        incident = await db.get(Incident, incident_id)
        if incident is None or not incident.agent_id:
            await bot.answer_callback(cq["id"], "Không tìm thấy sự cố hoặc Agent", show_alert=True)
            return
        agent_id = incident.agent_id
        cmd_id = f"tg_{uuid.uuid4().hex[:10]}"
        try:
            svc = CommandService(db)
            await svc.issue_command(CommandCreate(id=cmd_id, agent_id=agent_id, action=action, payload=payload))
            await db.commit()
        except Exception as exc:  # noqa: BLE001
            await db.rollback()
            detail = getattr(exc, "detail", None) or getattr(exc, "message", None) or type(exc).__name__
            await bot.answer_callback(cq["id"], str(detail)[:180], show_alert=True)
            await bot.send_message(admin_chat_id, f"❌ <b>Không gửi được lệnh {_esc(title)}</b>\n{_esc(detail)}")
            return
    online_note = "Agent đang Online — sẽ thực thi trong nhịp kế tiếp (~5s)." if ac.online(agent_id) else "Agent hiện đang Offline — lệnh đã xếp hàng chờ."
    await bot.answer_callback(cq["id"], f"Đã gửi lệnh {title}")
    await bot.send_message(
        admin_chat_id,
        (
            f"✅ <b>Đã gửi lệnh: {_esc(title)}</b>\n"
            f"{_DIVIDER}\n"
            f"• <b>Máy trạm:</b> <code>{_esc(agent_id)}</code>\n"
            f"• <b>Lệnh:</b> <code>{_esc(action)}</code> (ID: <code>{_esc(cmd_id)}</code>)\n"
            f"• <b>Trạng thái:</b> {online_note}"
        ),
    )


async def _handle_isolate_prompt(session_factory, bot, cq, admin_chat_id, incident_id: str) -> None:
    async with session_factory() as db:
        incident = await db.get(Incident, incident_id)
        if incident is None or not incident.agent_id:
            await bot.answer_callback(cq["id"], "Không tìm thấy máy trạm", show_alert=True)
            return
        agent = await db.get(Agent, incident.agent_id)
        label = (agent.hostname if agent and agent.hostname else incident.agent_id)
    await bot.answer_callback(cq["id"], f"Xác nhận cô lập {label}?")
    await bot.send_message(
        admin_chat_id,
        (
            f"⚠️ <b>Xác nhận cô lập máy trạm</b> <code>{_esc(label)}</code>?\n"
            f"{_DIVIDER}\n"
            "Cô lập mạng sẽ chặn kết nối ra/vào của máy (vẫn giữ kênh quản trị về Manager) và có cơ chế tự hoàn nguyên.\n"
            f"• <b>Sự cố:</b> <code>{_esc(incident_id)}</code>\n"
            "Bấm <b>Xác nhận cô lập</b> để thực thi, hoặc <b>Hủy</b>."
        ),
        reply_markup=confirm_isolate_keyboard(incident_id, label),
    )


async def _handle_isolate_confirm(session_factory, bot, cq, admin_chat_id, incident_id: str) -> None:
    async with session_factory() as db:
        incident = await db.get(Incident, incident_id)
        if incident is None or not incident.agent_id:
            await bot.answer_callback(cq["id"], "Không tìm thấy sự cố", show_alert=True)
            return
        agent_id = incident.agent_id
        try:
            svc = ResponseActionService(db)
            act = await svc.create_and_apply_action(
                agent_id=agent_id,
                action_type="isolate",
                action_params={"confirmed": True, "reason": "Cô lập qua Telegram (admin xác nhận)"},
                incident_id=incident.id,
                actor=_ACTOR,
            )
            act_id = act.id
            await db.commit()
        except Exception as exc:  # noqa: BLE001
            await db.rollback()
            detail = getattr(exc, "detail", None) or getattr(exc, "message", None) or str(exc) or type(exc).__name__
            await bot.answer_callback(cq["id"], str(detail)[:180], show_alert=True)
            await bot.send_message(
                admin_chat_id,
                f"🔒 <b>Chưa thể cô lập</b> <code>{_esc(agent_id)}</code>\n{_esc(detail)}",
            )
            return
    await bot.answer_callback(cq["id"], f"Đã gửi lệnh cô lập {agent_id}")
    await bot.send_message(
        admin_chat_id,
        (
            f"🔒 <b>Đã gửi lệnh cô lập máy trạm</b> <code>{_esc(agent_id)}</code>\n"
            f"{_DIVIDER}\n"
            f"• <b>Action ID:</b> <code>{_esc(act_id)}</code>\n"
            "• Lệnh đã xếp hàng gửi tới Agent. Bấm <b>Gỡ cô lập</b> khi cần khôi phục kết nối."
        ),
        reply_markup=unisolate_keyboard(agent_id),
    )


async def _handle_unisolate(session_factory, bot, cq, admin_chat_id, agent_id: str) -> None:
    async with session_factory() as db:
        try:
            svc = ResponseActionService(db)
            act = await svc.create_and_apply_action(
                agent_id=agent_id,
                action_type="unisolate",
                action_params={"confirmed": True, "reason": "Gỡ cô lập qua Telegram (admin xác nhận)"},
                incident_id=None,
                actor=_ACTOR,
            )
            act_id = act.id
            await db.commit()
        except Exception as exc:  # noqa: BLE001
            await db.rollback()
            detail = getattr(exc, "detail", None) or getattr(exc, "message", None) or str(exc) or type(exc).__name__
            await bot.answer_callback(cq["id"], str(detail)[:180], show_alert=True)
            await bot.send_message(admin_chat_id, f"🔓 <b>Chưa gỡ cô lập được</b>\n{_esc(detail)}")
            return
    await bot.answer_callback(cq["id"], f"Đã gửi lệnh gỡ cô lập {agent_id}")
    await bot.send_message(
        admin_chat_id,
        f"🔓 <b>Đã gửi lệnh gỡ cô lập</b> cho <code>{_esc(agent_id)}</code> (Action: <code>{_esc(act_id)}</code>).",
    )


async def _blockable_ip(db, incident):
    """(ip, basis, blocked_reason) for the incident's attributed source IP via existing suggestion logic."""
    items = await ac.suggestions(db, incident)
    allowed = [i for i in items if i.get("allowed") and i.get("ip")]
    if allowed:
        pick = allowed[0]
        basis = (pick.get("basis") or ["nguồn tấn công trong sự cố"])[0]
        return pick["ip"], basis, None
    reason = next((i.get("protected_reason") for i in items if i.get("protected_reason")), None)
    return None, None, (reason or "Sự cố này không có IP nguồn hợp lệ để chặn")


def _evidence_pids(evidence: Dict[str, Any]) -> set:
    """Các PID mà bằng chứng của một sự cố nêu tên: tiến trình, tiến trình cha, các tiến trình giữ socket."""
    pids = set()
    for key in ("process", "parent"):
        node = evidence.get(key)
        if isinstance(node, dict):
            pids.update(p for p in (node.get("pid"), node.get("parent_pid")) if isinstance(p, int))
    net = evidence.get("network")
    if isinstance(net, dict):
        if isinstance(net.get("pid"), int):
            pids.add(net["pid"])
        for holder in net.get("holders") or []:
            if isinstance(holder, dict):
                pids.update(p for p in (holder.get("pid"), holder.get("parent_pid")) if isinstance(p, int))
    return pids


async def _related_blockable(db, incident: Incident) -> List[Dict[str, Any]]:
    """Sự cố KHÁC trên cùng máy, trong RELATED_WINDOW quanh sự cố này, có địa chỉ chặn được (theo đúng logic gợi ý có
    sẵn, áp cho chính sự cố đó). Chỉ đọc. Không suy địa chỉ từ dòng lệnh hay từ bất cứ thứ gì chưa được xác minh.
    Sự cố có chung PID với sự cố này (cùng chuỗi tiến trình) xếp trước, rồi tới sự cố gần nhất về thời gian."""
    if not incident.agent_id or incident.created_at is None:
        return []
    rows = (await db.execute(
        select(Incident).where(
            Incident.agent_id == incident.agent_id,
            Incident.id != incident.id,
            Incident.created_at >= incident.created_at - RELATED_WINDOW,
            Incident.created_at <= incident.created_at + RELATED_WINDOW,
        ).order_by(Incident.created_at.desc()).limit(40)
    )).scalars().all()
    own_process = (incident.detection_evidence or {}).get("process")
    own_pid = own_process.get("pid") if isinstance(own_process, dict) else None
    found: List[Dict[str, Any]] = []
    for other in rows:
        try:
            ip, basis, _ = await _blockable_ip(db, other)
        except Exception:  # noqa: BLE001 - một sự cố lỗi không được làm hỏng cả gợi ý
            continue
        if ip is None:
            continue
        same_chain = isinstance(own_pid, int) and own_pid in _evidence_pids(other.detection_evidence or {})
        gap = abs((other.created_at - incident.created_at).total_seconds())
        found.append({"ip": ip, "basis": basis, "incident": other, "same_chain": same_chain, "gap": gap,
                      "pid": own_pid if same_chain else None})
    found.sort(key=lambda item: (not item["same_chain"], item["gap"]))
    picked, seen = [], set()
    for item in found:
        if item["ip"] in seen:
            continue
        seen.add(item["ip"])
        picked.append(item)
        if len(picked) >= RELATED_MAX:
            break
    return picked


def related_block_keyboard(related: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Mỗi nút mở bước XÁC NHẬN chặn của chính sự cố có địa chỉ (callback "b:" có sẵn) — chưa chặn gì."""
    return {"inline_keyboard": [
        [{"text": f"🚫 Chặn {item['ip']} (sự cố {item['incident'].created_at.strftime('%H:%M:%S')})",
          "callback_data": f"b:{item['incident'].id}"}]
        for item in related
    ]}


def _related_block_text(incident_id: str, related: List[Dict[str, Any]]) -> str:
    lines = [
        "🚫 <b>Chặn IP</b>",
        "Sự cố này không ghi địa chỉ nguồn đã xác minh, nên không chặn trực tiếp từ đây được.",
        f"Mã: <code>{_esc(incident_id)}</code>",
        _DIVIDER,
        "Sự cố khác <b>trên cùng máy</b>, trong 10 phút quanh đó, có địa chỉ để chặn:",
    ]
    for item in related:
        other = item["incident"]
        link = (f" · cùng chuỗi tiến trình (PID {item['pid']})" if item["same_chain"] else "")
        lines.append(f"• <code>{_esc(item['ip'])}</code> — {_esc((other.title or '')[:70])} "
                     f"(🕒 {other.created_at.strftime('%H:%M:%S')}){link}")
    lines.append("")
    lines.append("Bấm nút bên dưới để mở bước xác nhận chặn theo sự cố đó. Chưa có gì bị chặn.")
    return "\n".join(lines)


async def _handle_block(session_factory, bot, cq, admin_chat_id, incident_id) -> None:
    """Step 1 of the block: ask the admin to confirm. Creates NOTHING — the real block waits for Xác nhận."""
    related: List[Dict[str, Any]] = []
    async with session_factory() as db:
        incident = await db.get(Incident, incident_id)
        if incident is None:
            await bot.answer_callback(cq["id"], "Không tìm thấy sự cố", show_alert=True)
            return
        if not incident.agent_id:
            await bot.answer_callback(cq["id"], "Sự cố không gắn Agent — không thể chặn", show_alert=True)
            return
        ip, basis, blocked_reason = await _blockable_ip(db, incident)
        if ip is None and settings.TELEGRAM_BLOCK_RELATED_ENABLED:
            try:
                related = await _related_blockable(db, incident)
            except Exception:  # noqa: BLE001 - gợi ý hỏng thì quay về câu trả lời cũ, không chặn gì
                logger.warning("related block lookup failed for %s", incident_id, exc_info=False)
                related = []
    if ip is None and related:
        await bot.answer_callback(cq["id"], "Sự cố này không ghi địa chỉ nguồn — xem gợi ý từ sự cố liên quan")
        await bot.send_message(admin_chat_id, _related_block_text(incident_id, related),
                               reply_markup=related_block_keyboard(related))
        return
    if ip is None:
        await bot.answer_callback(cq["id"], blocked_reason[:190], show_alert=True)
        await bot.send_message(admin_chat_id,
                               f"🚫 <b>Chặn IP</b>\n{_esc(blocked_reason)}\nMã: <code>{_esc(incident_id)}</code>")
        return
    await bot.answer_callback(cq["id"], f"Xác nhận chặn {ip}?")
    await bot.send_message(
        admin_chat_id,
        (
            f"⚠️ <b>Xác nhận chặn IP</b> <code>{_esc(ip)}</code>?\n"
            f"{_DIVIDER}\n"
            f"• <b>Cơ sở:</b> {_esc(basis)}\n"
            f"• <b>Sự cố:</b> <code>{_esc(incident_id)}</code>\n\n"
            "Bấm <b>Xác nhận</b> là chặn ngay — không cần duyệt thêm trên web. Bấm <b>Hủy</b> nếu chưa muốn chặn."
        ),
        reply_markup=confirm_block_keyboard(incident_id, ip),
    )


async def _report_block_outcome(session_factory, bot, admin_chat_id, block_id: str, ip: str, *,
                                wait_seconds: Optional[float] = None, poll_seconds: Optional[float] = None) -> str:
    """Chờ máy trạm xác nhận rồi nhắn KẾT QUẢ THẬT của lệnh chặn (chỉ đọc trạng thái, không ra lệnh gì thêm).
    Trả 'blocked' | 'failed' | 'pending' để kiểm thử."""
    wait = BLOCK_OUTCOME_WAIT_SECONDS if wait_seconds is None else wait_seconds
    poll = BLOCK_OUTCOME_POLL_SECONDS if poll_seconds is None else poll_seconds
    waited = 0.0
    while True:
        async with session_factory() as db:
            block = await db.get(IpBlock, block_id)
            status = getattr(block, "status", None)
            effect = getattr(block, "effective_state", None)
            error = getattr(block, "error", None)
            receipt = getattr(block, "receipt", None) or {}
        # "Đã chặn" CHỈ khi trạng thái tường lửa (từ biên nhận của máy trạm) là đang chặn. Trạng thái lệnh VERIFIED
        # một mình không đủ: một lệnh từng xác minh mà luật đã mất không phải là đang chặn.
        if effect in ("BLOCKED", "PARTIALLY_BLOCKED"):
            partial = effect == "PARTIALLY_BLOCKED"
            lines = [f"✅ <b>Đã chặn xong</b> <code>{_esc(ip)}</code>",
                     ("Máy trạm xác nhận luật tường lửa mới chặn được một chiều — nên kiểm tra lại trên web."
                      if partial else "Máy trạm vừa đọc lại tường lửa: luật chặn đang có hiệu lực ở cả hai chiều.")]
            if receipt.get("outcome") == "already_applied":
                lines.append("Luật này đã có sẵn từ trước; máy trạm vừa kiểm tra lại và xác nhận vẫn còn.")
            sessions = receipt.get("sessions_after") if isinstance(receipt.get("sessions_after"), list) else []
            if sessions:
                lines.append(f"⚠️ Còn {len(sessions)} kết nối cũ tới IP này. Gói tin của chúng đã bị chặn hai chiều "
                             "(phiên bị treo), nhưng tiến trình trên máy vẫn còn — xử lý tiến trình bằng ⚡ Lệnh Agent.")
            await bot.send_message(admin_chat_id, "\n".join(lines), reply_markup=unblock_keyboard(block_id))
            return "blocked"
        if status in ("FAILED", "VERIFICATION_FAILED", "REJECTED"):
            await bot.send_message(
                admin_chat_id,
                (f"❌ <b>CHƯA chặn được</b> <code>{_esc(ip)}</code>\n"
                 f"Máy trạm báo: {_esc((error or 'không rõ lý do')[:300])}\n"
                 "IP này hiện <b>không bị chặn</b>. Bạn có thể bấm lại 🚫 Chặn IP trên cảnh báo, "
                 "hoặc cô lập máy bằng ⚡ Lệnh Agent."))
            return "failed"
        if waited >= wait:
            await bot.send_message(
                admin_chat_id,
                (f"⏳ <b>Chưa nhận được xác nhận</b> cho lệnh chặn <code>{_esc(ip)}</code> sau {int(wait)} giây.\n"
                 "<b>Chưa thể coi là đã chặn.</b> Lệnh đã gửi tới máy trạm và có thể vẫn đang chạy. "
                 "Gõ /blocks để xem trạng thái hiện tại."))
            return "pending"
        await asyncio.sleep(poll)
        waited += poll


def _watch_block_outcome(session_factory, bot, admin_chat_id, block_id: str, ip: str) -> None:
    """Chạy nền việc chờ kết quả để vòng nhận tin của bot không bị chặn."""
    if BLOCK_OUTCOME_WAIT_SECONDS <= 0:
        return

    async def runner():
        try:
            await _report_block_outcome(session_factory, bot, admin_chat_id, block_id, ip)
        except Exception:  # noqa: BLE001 - báo kết quả là phần phụ, không được làm hỏng bot
            logger.exception("Telegram: không báo được kết quả chặn cho block %s", block_id)

    task = asyncio.get_running_loop().create_task(runner())
    _background.add(task)
    task.add_done_callback(_background.discard)


async def _handle_block_confirm(session_factory, bot, cq, admin_chat_id, incident_id) -> None:
    """Step 2: the admin's Xác nhận IS the approval. Runs request_block() + approve_block() -> real block dispatched.

    Admin ở xa chỉ có điện thoại nên không có bước duyệt nào khác: yêu cầu và phê duyệt đều ghi tên
    "telegram:admin", kèm một dòng nhật ký nêu nguồn duyệt "Telegram (admin)" để web hiện cùng một dấu vết."""
    async with session_factory() as db:
        incident = await db.get(Incident, incident_id)
        if incident is None or not incident.agent_id:
            await bot.answer_callback(cq["id"], "Không tìm thấy sự cố", show_alert=True)
            return
        ip, basis, blocked_reason = await _blockable_ip(db, incident)
        if ip is None:
            await bot.answer_callback(cq["id"], blocked_reason[:190], show_alert=True)
            return
        reason = f"Chặn qua Telegram (admin xác nhận) — {basis}"[:2000]
        try:
            block = await ac.request_block(db, incident.agent_id, ip, incident.id, reason, _ACTOR)
            was_pending = block.status == "PENDING_APPROVAL"     # False = IP này đã có lệnh chặn từ trước
            rechecking = False
            if was_pending:
                block = await ac.approve_block(db, block.id, _ACTOR)
            elif block.status not in ac.IN_FLIGHT and block.effective_state in ac.REASSERTABLE:
                # Bản ghi nói "đang chặn", nhưng máy trạm có thể đã khởi động lại và mất luật. Không trả lời từ bản
                # ghi: gửi lại đúng lệnh đó để máy trạm đọc tường lửa thật, luật mất thì áp lại.
                block = await ac.reassert_block(db, block.id, _ACTOR)
                rechecking = block.status == "DISPATCHED"
            block_id, status = block.id, getattr(block, "status", "DISPATCHED")
            effect = getattr(block, "effective_state", None)
            if was_pending:
                await ac.event(db, block.id, "telegram_confirmed", _ACTOR, approval_source=APPROVAL_SOURCE,
                               incident_id=incident.id, ip=ip)
            await db.commit()
        except Exception as exc:  # noqa: BLE001 - surface the service's own message, do not crash the loop
            await db.rollback()
            detail = getattr(exc, "detail", None) or type(exc).__name__
            await bot.answer_callback(cq["id"], str(detail)[:190], show_alert=True)
            await bot.send_message(admin_chat_id,
                                   f"🚫 <b>Chưa chặn được</b> <code>{_esc(ip)}</code>\n{_esc(detail)}")
            return
    if not was_pending:
        await bot.answer_callback(cq["id"], f"{ip} đã có lệnh chặn — đang kiểm tra lại")
        await bot.send_message(
            admin_chat_id,
            (f"ℹ️ <code>{_esc(ip)}</code> <b>đã có lệnh chặn từ trước</b> — không tạo lệnh mới.\n"
             + ("Tôi đang yêu cầu máy trạm đọc lại tường lửa (luật mất thì áp lại) và sẽ nhắn kết quả thật ngay."
                if rechecking else "Lệnh đó đang được thực thi; tôi sẽ nhắn kết quả thật khi máy trạm trả lời.")
             + "\nBấm <b>♻️ Gỡ chặn</b> bên dưới khi cần thu hồi."),
            reply_markup=unblock_keyboard(block_id))
        _watch_block_outcome(session_factory, bot, admin_chat_id, block_id, ip)
        return
    await bot.answer_callback(cq["id"], f"Đã gửi lệnh chặn {ip}")
    await bot.send_message(
        admin_chat_id,
        (
            f"🚫 <b>Đã gửi lệnh chặn</b> <code>{_esc(ip)}</code>\n"
            f"{_DIVIDER}\n"
            "• Bạn đã xác nhận trên Telegram — không cần duyệt thêm trên web.\n"
            "• Máy trạm đang áp dụng luật tường lửa; tôi sẽ nhắn lại ngay khi máy xác nhận.\n"
            f"• Nhật ký ghi người duyệt: <b>{APPROVAL_SOURCE}</b> (xem lại ở trang Chặn IP trên web).\n"
            "• Bấm <b>♻️ Gỡ chặn</b> bên dưới khi cần thu hồi."
        ),
        reply_markup=unblock_keyboard(block_id),
    )
    _watch_block_outcome(session_factory, bot, admin_chat_id, block_id, ip)


async def _handle_block_cancel(session_factory, bot, cq, admin_chat_id, incident_id) -> None:
    await bot.answer_callback(cq["id"], "Đã hủy")
    await bot.send_message(admin_chat_id,
                           f"✖️ <b>Đã hủy</b> — không chặn IP cho sự cố <code>{_esc(incident_id)}</code>.")


async def _handle_unblock(session_factory, bot, cq, admin_chat_id, block_id) -> None:
    """Gỡ chặn: request_unblock() + approve_unblock() on the existing block. block_ip execution code untouched."""
    async with session_factory() as db:
        try:
            unblock = await ac.request_unblock(db, block_id, "Gỡ chặn qua Telegram (admin xác nhận)", _ACTOR)
            unblock = await ac.approve_unblock(db, unblock.id, _ACTOR)
            ip = getattr(unblock, "target_ip", "") or ""
            await db.commit()
        except Exception as exc:  # noqa: BLE001
            await db.rollback()
            detail = getattr(exc, "detail", None) or type(exc).__name__
            await bot.answer_callback(cq["id"], str(detail)[:190], show_alert=True)
            await bot.send_message(admin_chat_id, f"♻️ <b>Chưa gỡ chặn được</b>\n{_esc(detail)}")
            return
    await bot.answer_callback(cq["id"], f"Đã gửi lệnh gỡ chặn {ip}")
    await bot.send_message(admin_chat_id,
                           f"♻️ <b>Đã gửi lệnh gỡ chặn</b> <code>{_esc(ip)}</code> (chờ Agent xác nhận).")


# ── SOC Overview Views (Slash commands & Main Menu) ──────────────────────────────────────────────

async def _send_status_view(session_factory, bot: TelegramBot, admin_chat_id: str) -> None:
    async with session_factory() as db:
        agents = list((await db.scalars(select(Agent))).all())
        online_cnt = sum(1 for a in agents if ac.online(a.id))
        open_cnt = await db.scalar(
            select(func.count()).select_from(Incident).where(Incident.status == IncidentStatus.OPEN)
        ) or 0
        crit_cnt = await db.scalar(
            select(func.count()).select_from(Incident).where(
                Incident.status == IncidentStatus.OPEN,
                Incident.severity == IncidentSeverity.CRITICAL,
            )
        ) or 0
        blocks_cnt = await db.scalar(
            select(func.count()).select_from(IpBlock).where(IpBlock.effective_state == "BLOCKED")
        ) or 0
        latest = await resolve_target_incident(db, None)
    text = format_status_card(
        online_agents=online_cnt,
        total_agents=len(agents),
        open_incidents=open_cnt,
        critical_incidents=crit_cnt,
        active_blocks=blocks_cnt,
        latest_incident_id=latest.id if latest else None,
        latest_incident_title=latest.title if latest else None,
    )
    await bot.send_message(admin_chat_id, text, reply_markup=main_menu_keyboard())


async def _send_incidents_view(session_factory, bot: TelegramBot, admin_chat_id: str) -> None:
    async with session_factory() as db:
        stmt = (
            select(Incident)
            .where(Incident.status == IncidentStatus.OPEN)
            .order_by(Incident.risk_score.desc(), Incident.created_at.desc())
            .limit(5)
        )
        items = list((await db.scalars(stmt)).all())
    if not items:
        await bot.send_message(
            admin_chat_id,
            "✅ <b>Không có sự cố nào đang mở</b> — hệ thống hiện ổn định.",
            reply_markup=main_menu_keyboard(),
        )
        return
    lines = [f"🚨 <b>Top {len(items)} sự cố đang mở</b>", _DIVIDER]
    btn_rows: List[List[Dict[str, str]]] = []
    for idx, inc in enumerate(items, 1):
        lines.append(
            f"{idx}. {severity_badge(inc.severity)} · <b>{inc.risk_score:.0f}/100</b>\n"
            f"   <b>{_esc(inc.title[:80])}</b>\n"
            f"   Agent: <code>{_esc(inc.agent_id or '—')}</code> · Mã: <code>{_esc(inc.id)}</code>"
        )
        btn_rows.append([
            {"text": f"🔍 #{idx} Phân tích", "callback_data": f"a:{inc.id}"},
            {"text": f"💬 #{idx} Hỏi AI", "callback_data": f"qm:{inc.id}"},
            {"text": f"⚡ #{idx} Lệnh", "callback_data": f"cm:{inc.id}"},
        ])
    await bot.send_message(admin_chat_id, "\n\n".join(lines), reply_markup={"inline_keyboard": btn_rows})


async def _send_agents_view(session_factory, bot: TelegramBot, admin_chat_id: str) -> None:
    async with session_factory() as db:
        agents = list((await db.scalars(select(Agent).limit(10))).all())
    if not agents:
        await bot.send_message(admin_chat_id, "🖥️ Chưa có máy trạm nào đăng ký.", reply_markup=main_menu_keyboard())
        return
    lines = [f"🖥️ <b>Danh sách máy trạm ({len(agents)})</b>", _DIVIDER]
    for a in agents:
        on = ac.online(a.id)
        dot = "🟢" if on else "⚪"
        st = getattr(a.status, "value", str(a.status))
        cpu = f"{a.cpu_usage:.0f}%" if getattr(a, "cpu_usage", None) is not None else "—"
        ram = f"{a.ram_usage:.0f}%" if getattr(a, "ram_usage", None) is not None else "—"
        lines.append(
            f"{dot} <b>{_esc(a.hostname or a.id)}</b> (<code>{_esc(a.ip_address or '—')}</code>)\n"
            f"   Trạng thái: <code>{_esc(st)}</code> · CPU <code>{cpu}</code> · RAM <code>{ram}</code>"
        )
    await bot.send_message(admin_chat_id, "\n\n".join(lines), reply_markup=main_menu_keyboard())


async def _send_blocks_view(session_factory, bot: TelegramBot, admin_chat_id: str) -> None:
    async with session_factory() as db:
        stmt = (
            select(IpBlock)
            .where(IpBlock.effective_state == "BLOCKED")
            .order_by(IpBlock.created_at.desc())
            .limit(8)
        )
        blocks = list((await db.scalars(stmt)).all())
        # Lệnh đã gửi nhưng máy trạm chưa xác nhận, và yêu cầu còn nằm ở hàng chờ duyệt (chặn tự động theo chính
        # sách): nói ra để "không có IP nào đang bị chặn" không bị hiểu là "không có gì đang dở".
        sending = int(await db.scalar(select(func.count()).select_from(IpBlock)
                                      .where(IpBlock.effective_state == "BLOCKING")) or 0)
        waiting = int(await db.scalar(select(func.count()).select_from(IpBlock)
                                      .where(IpBlock.status == "PENDING_APPROVAL")) or 0)
    notes = []
    if sending:
        notes.append(f"⏳ {sending} lệnh chặn đã gửi, đang chờ máy trạm xác nhận.")
    if waiting:
        notes.append(f"📝 {waiting} yêu cầu chặn đang chờ duyệt — mở trang <b>Chặn IP</b> trên web để duyệt hoặc từ chối.")
    if not blocks:
        await bot.send_message(
            admin_chat_id,
            "\n".join(["✅ <b>Không có địa chỉ IP nào đang bị chặn.</b>"] + notes),
            reply_markup=main_menu_keyboard(),
        )
        return
    lines = [f"🚫 <b>IP đang bị chặn ({len(blocks)})</b>", _DIVIDER] + notes
    btn_rows: List[List[Dict[str, str]]] = []
    for b in blocks:
        lines.append(
            f"• <code>{_esc(b.target_ip)}</code> trên <code>{_esc(b.agent_id)}</code>\n"
            f"  <i>{_esc((b.reason or '')[:90])}</i>"
        )
        btn_rows.append([{"text": f"♻️ Gỡ chặn {b.target_ip}", "callback_data": f"u:{b.id}"}])
    await bot.send_message(admin_chat_id, "\n\n".join(lines), reply_markup={"inline_keyboard": btn_rows})


async def _handle_menu_callback(session_factory, bot: TelegramBot, cq: Dict[str, Any], admin_chat_id: str, view: str) -> None:
    if view == "status":
        await bot.answer_callback(cq["id"], "Đang tải tổng quan SOC")
        await _send_status_view(session_factory, bot, admin_chat_id)
    elif view == "incidents":
        await bot.answer_callback(cq["id"], "Đang tải sự cố đang mở")
        await _send_incidents_view(session_factory, bot, admin_chat_id)
    elif view == "agents":
        await bot.answer_callback(cq["id"], "Đang tải máy trạm")
        await _send_agents_view(session_factory, bot, admin_chat_id)
    elif view == "blocks":
        await bot.answer_callback(cq["id"], "Đang tải danh sách IP đang chặn")
        await _send_blocks_view(session_factory, bot, admin_chat_id)
    elif view == "qa":
        await _handle_qa_menu(session_factory, bot, cq, admin_chat_id, "latest")
    else:
        await bot.answer_callback(cq["id"], "Hướng dẫn bot")
        await bot.send_message(admin_chat_id, format_help_card(settings.TELEGRAM_AGENT_C_ENABLED), reply_markup=main_menu_keyboard())


# ── Update Dispatchers ───────────────────────────────────────────────────────────────────────────

_KNOWN_ACTIONS = {
    "a", "b", "bc", "bx", "u",
    "qm", "q1", "q2", "q3", "q4",
    "cm", "ast", "yara", "inv",
    "iso", "isoc", "isox", "uiso",
    "m",
}


async def handle_callback(session_factory, bot: TelegramBot, cq: Dict[str, Any], admin_chat_id: str) -> bool:
    """Dispatch one callback_query. Returns True if it was ours to act on (admin + known action)."""
    if _callback_chat_id(cq) != str(admin_chat_id):
        logger.info("Telegram: ignoring callback from a non-admin chat")
        return False
    data = cq.get("data") or ""
    action, _, arg = data.partition(":")
    if not arg or action not in _KNOWN_ACTIONS:
        await bot.answer_callback(cq.get("id", ""), "")
        return False
    if action == "a":
        await _handle_analyze(session_factory, bot, cq, admin_chat_id, arg)
    elif action == "b":
        await _handle_block(session_factory, bot, cq, admin_chat_id, arg)
    elif action == "bc":
        await _handle_block_confirm(session_factory, bot, cq, admin_chat_id, arg)
    elif action == "bx":
        await _handle_block_cancel(session_factory, bot, cq, admin_chat_id, arg)
    elif action == "u":
        await _handle_unblock(session_factory, bot, cq, admin_chat_id, arg)
    elif action == "qm":
        await _handle_qa_menu(session_factory, bot, cq, admin_chat_id, arg)
    elif action in _QUICK_QUESTIONS:
        await _handle_quick_question(session_factory, bot, cq, admin_chat_id, action, arg)
    elif action == "cm":
        await _handle_cmd_menu(session_factory, bot, cq, admin_chat_id, arg)
    elif action == "ast":
        await _handle_agent_status(session_factory, bot, cq, admin_chat_id, arg)
    elif action == "yara":
        await _handle_safe_agent_command(
            session_factory, bot, cq, admin_chat_id, arg,
            action="yara_scan", title="Quét YARA nhanh", payload={"path": "/tmp/uploads", "source": "telegram"},
        )
    elif action == "inv":
        await _handle_safe_agent_command(
            session_factory, bot, cq, admin_chat_id, arg,
            action="collect_package_inventory", title="Cập nhật kho gói phần mềm (CVE)", payload={"source": "telegram"},
        )
    elif action == "iso":
        await _handle_isolate_prompt(session_factory, bot, cq, admin_chat_id, arg)
    elif action == "isoc":
        await _handle_isolate_confirm(session_factory, bot, cq, admin_chat_id, arg)
    elif action == "isox":
        await bot.answer_callback(cq["id"], "Đã hủy")
        await bot.send_message(admin_chat_id, f"✖️ <b>Đã hủy</b> — không cô lập máy cho sự cố <code>{_esc(arg)}</code>.")
    elif action == "uiso":
        await _handle_unisolate(session_factory, bot, cq, admin_chat_id, arg)
    elif action == "m":
        await _handle_menu_callback(session_factory, bot, cq, admin_chat_id, arg)
    return True


async def handle_message(session_factory, bot: TelegramBot, msg: Dict[str, Any], admin_chat_id: str) -> bool:
    """Handle admin slash commands and free-text incident Q&A. Non-admin / non-text is ignored."""
    chat_id = (msg.get("chat") or {}).get("id")
    if chat_id is None or str(chat_id) != str(admin_chat_id):
        return False
    text = (msg.get("text") or "").strip()
    if not text:
        return False

    if text.startswith("/"):
        cmd = text.split()[0].split("@")[0].lower()
        if cmd in ("/start", "/menu", "/help"):
            await bot.send_message(admin_chat_id, format_help_card(settings.TELEGRAM_AGENT_C_ENABLED), reply_markup=main_menu_keyboard())
            return True
        if cmd == "/status":
            await _send_status_view(session_factory, bot, admin_chat_id)
            return True
        if cmd == "/incidents":
            await _send_incidents_view(session_factory, bot, admin_chat_id)
            return True
        if cmd == "/agents":
            await _send_agents_view(session_factory, bot, admin_chat_id)
            return True
        if cmd == "/blocks":
            await _send_blocks_view(session_factory, bot, admin_chat_id)
            return True
        await bot.send_message(
            admin_chat_id,
            f"ℹ️ Lệnh <code>{_esc(cmd)}</code> chưa hỗ trợ. Gõ /menu để mở bảng điều khiển.",
            reply_markup=main_menu_keyboard(),
        )
        return True

    await bot.send_chat_action(admin_chat_id, "typing")
    async with session_factory() as db:
        incident = await resolve_target_incident(db, None)
        inc_id = incident.id if incident else None
        inc_title = incident.title if incident else None
        route = (await tqa.decide_route(db, text, has_incident=incident is not None)
                 if settings.TELEGRAM_AGENT_C_ENABLED else None)
    if route is None:                          # cờ tắt: hành vi cũ
        answer = await answer_incident_question(session_factory, text, incident_id=inc_id)
        card = format_qa_card(question=text, answer=answer, incident_id=inc_id, incident_title=inc_title)
        await bot.send_message(admin_chat_id, card, reply_markup=qa_followup_keyboard(inc_id))
        return True

    # ĐỊNH TUYẾN: câu về sự cố/nội bộ → Agent C chạy cục bộ; câu tra CVE/công khai → Agent A.
    if route["to"] == "rule":
        await bot.send_message(admin_chat_id, format_qa_card(question=text, answer=tqa.RULE_ON_WEB),
                               reply_markup=qa_followup_keyboard(inc_id))
        return True
    if route["to"] == "none":
        await bot.send_message(admin_chat_id, format_qa_card(question=text, answer=tqa._NO_INCIDENT),
                               reply_markup=main_menu_keyboard())
        return True
    if route["to"] == "cve":
        async def send_public(answer):
            card = format_qa_card(question=text, answer=answer or tqa._FAILED,
                                  source="Trợ lý tra cứu lỗ hổng · dữ liệu công khai và kết quả quét của hệ thống")
            await bot.send_message(admin_chat_id, card, reply_markup=main_menu_keyboard())

        await _deliver(bot, admin_chat_id, lambda: tqa.answer_public_question(session_factory, text), send_public,
                       interim="⏳ <b>Đang tra cứu lỗ hổng…</b> Tôi sẽ nhắn kết quả ngay khi xong.")
        return True

    async def send(result):
        card = format_qa_card(question=text, answer=tqa.phone_answer(result), incident_id=inc_id,
                              incident_title=inc_title)
        await bot.send_message(admin_chat_id, card, reply_markup=qa_followup_keyboard(inc_id))

    await _deliver(bot, admin_chat_id, lambda: tqa.ask_agent_c(session_factory, text, incident_id=inc_id), send,
                   interim=_interim_text(inc_id))
    return True


async def process_updates(session_factory, bot: TelegramBot, admin_chat_id: str) -> int:
    """One getUpdates round: advance the persisted offset and handle admin callbacks. Returns # handled."""
    async with session_factory() as db:
        rt = await _runtime(db)
        offset = rt.update_offset
        await db.commit()

    updates = await bot.get_updates(offset)
    handled = 0
    max_update_id = offset - 1
    for upd in updates:
        max_update_id = max(max_update_id, int(upd.get("update_id", max_update_id)))
        cq = upd.get("callback_query")
        if cq:
            try:
                if await handle_callback(session_factory, bot, cq, admin_chat_id):
                    handled += 1
            except Exception:  # noqa: BLE001 - one bad update must not drop the whole batch / offset advance
                logger.exception("Telegram: callback handling failed")
        elif upd.get("message"):
            try:
                if await handle_message(session_factory, bot, upd["message"], admin_chat_id):
                    handled += 1
            except Exception:  # noqa: BLE001 - one bad update must not drop the whole batch / offset advance
                logger.exception("Telegram: message handling failed")
        # anything else is consumed (offset advances) but otherwise ignored

    if updates:
        async with session_factory() as db:
            rt = await _runtime(db)
            rt.update_offset = max_update_id + 1  # ack everything up to here
            await db.commit()
    return handled
