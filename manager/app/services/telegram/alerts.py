"""Alert composition + button handling.

New-incident alerts are found by polling the DB (decoupled from the WebSocket ingest loop, so a slow Telegram
call never blocks agent telemetry). The two buttons call the Manager's existing capabilities IN-PROCESS:

  • Phân tích  -> reads the stored triage AIAnalysis (the same row GET /ai-analysis serves). No model re-run on a tap.
  • Chặn IP    -> access_control.request_block(): creates a PENDING_APPROVAL block for the incident's attributed
                  source IP (from access_control.suggestions). The admin still approves it in the Dashboard — no
                  approval step is removed, and the block_ip execution code is untouched.

Only callback presses whose chat id equals TELEGRAM_ADMIN_CHAT_ID are acted on; anything else is ignored.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from app.models.ai_analysis import AIAnalysis
from app.models.incident import Incident
from app.models.telegram import TelegramRuntime, TelegramSentIncident
from app.services.response import access_control as ac
from app.services.telegram.bot import TelegramBot

logger = logging.getLogger("larp.telegram")

MAX_BATCH = 5  # cap alerts sent per poll so a backlog trickles instead of blasting
_ACTOR = "telegram:admin"

_SEV_LABEL = {"low": "🟢 Thấp", "medium": "🟡 Trung bình", "high": "🟠 Cao", "critical": "🔴 Nghiêm trọng"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _esc(value: Any) -> str:
    """HTML-escape untrusted strings (titles/agent ids can carry attacker-controlled fragments)."""
    return (str(value if value is not None else "")
            .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _sev(incident: Incident) -> str:
    raw = getattr(incident.severity, "value", None) or getattr(incident.severity, "name", None) or incident.severity
    return _SEV_LABEL.get(str(raw).lower(), f"⚪ {_esc(raw)}")


def keyboard(incident_id: str) -> Dict[str, Any]:
    return {"inline_keyboard": [[
        {"text": "🔍 Phân tích", "callback_data": f"a:{incident_id}"},
        {"text": "🚫 Chặn IP", "callback_data": f"b:{incident_id}"},
    ]]}


async def _primary_source_ip(db, incident: Incident) -> Optional[str]:
    """The IP the Detection Engine attributed to this incident (first allowed one), via existing logic."""
    try:
        items = await ac.suggestions(db, incident)
    except Exception:  # noqa: BLE001 - suggestion failure must not stop the alert
        return None
    allowed = [i for i in items if i.get("allowed") and i.get("ip")]
    pool = allowed or [i for i in items if i.get("ip")]
    return pool[0]["ip"] if pool else None


def alert_text(incident: Incident, source_ip: Optional[str]) -> str:
    when = ""
    if getattr(incident, "created_at", None):
        try:
            when = incident.created_at.strftime("%H:%M:%S %d/%m")
        except Exception:  # noqa: BLE001
            when = ""
    lines = [
        f"🚨 <b>Sự cố mới</b> — {_sev(incident)}",
        f"<b>{_esc(incident.title)}</b>",
        f"Agent: <code>{_esc(incident.agent_id)}</code> · Điểm: {incident.risk_score:.0f}",
    ]
    if source_ip:
        lines.append(f"Nguồn: <code>{_esc(source_ip)}</code>")
    lines.append(f"Mã: <code>{_esc(incident.id)}</code>" + (f" · {when}" if when else ""))
    return "\n".join(lines)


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


# ── Button handling ──────────────────────────────────────────────────────────────────────────────

def _callback_chat_id(cq: Dict[str, Any]) -> Optional[str]:
    msg = cq.get("message") or {}
    chat_id = (msg.get("chat") or {}).get("id")
    if chat_id is None:
        chat_id = (cq.get("from") or {}).get("id")
    return None if chat_id is None else str(chat_id)


async def _analysis_text(db, incident_id: str) -> str:
    stmt = (select(AIAnalysis)
            .where(AIAnalysis.incident_id == incident_id, AIAnalysis.analysis_type == "triage")
            .order_by(AIAnalysis.created_at.desc())
            .limit(1))
    a = (await db.scalars(stmt)).first()
    if a is None:
        return ("🔍 <b>Phân tích</b>\nChưa có phân tích AI cho sự cố này (triage có thể đang chạy).\n"
                "Mở Dashboard để xem hoặc chạy lại phân tích.")
    parts = ["🔍 <b>Phân tích AI</b>"]
    if a.summary:
        parts.append(_esc(a.summary.strip())[:700])
    if a.root_cause:
        parts.append(f"<b>Nguyên nhân gốc:</b> {_esc(a.root_cause.strip())[:300]}")
    techniques = a.mitre_techniques or []
    if techniques:
        labels = []
        for t in techniques[:4]:
            if isinstance(t, dict):
                labels.append(_esc(t.get("id") or t.get("technique_id") or t.get("name") or ""))
        labels = [x for x in labels if x]
        if labels:
            parts.append("<b>MITRE:</b> " + ", ".join(labels))
    parts.append(f"<i>Độ tin cậy: {a.confidence:.0%} · {_esc(a.model_name or 'n/a')}</i>")
    return "\n".join(parts)


async def _handle_analyze(session_factory, bot, cq, admin_chat_id, incident_id) -> None:
    async with session_factory() as db:
        incident = await db.get(Incident, incident_id)
        if incident is None:
            await bot.answer_callback(cq["id"], "Không tìm thấy sự cố", show_alert=True)
            return
        text = await _analysis_text(db, incident_id)
    await bot.answer_callback(cq["id"], "Đã gửi phân tích")
    await bot.send_message(admin_chat_id, text)


async def _handle_block(session_factory, bot, cq, admin_chat_id, incident_id) -> None:
    async with session_factory() as db:
        incident = await db.get(Incident, incident_id)
        if incident is None:
            await bot.answer_callback(cq["id"], "Không tìm thấy sự cố", show_alert=True)
            return
        if not incident.agent_id:
            await bot.answer_callback(cq["id"], "Sự cố không gắn Agent — không thể chặn", show_alert=True)
            return
        items = await ac.suggestions(db, incident)
        allowed = [i for i in items if i.get("allowed") and i.get("ip")]
        if not allowed:
            blocked_reason = next((i.get("protected_reason") for i in items if i.get("protected_reason")), None)
            msg = blocked_reason or "Sự cố này không có IP nguồn hợp lệ để chặn"
            await bot.answer_callback(cq["id"], msg[:190], show_alert=True)
            await bot.send_message(admin_chat_id, f"🚫 <b>Chặn IP</b>\n{_esc(msg)}\nMã: <code>{_esc(incident_id)}</code>")
            return
        pick = allowed[0]
        ip = pick["ip"]
        basis = (pick.get("basis") or ["nguồn tấn công trong sự cố"])[0]
        reason = f"Chặn qua Telegram — {basis}"[:2000]
        try:
            block = await ac.request_block(db, incident.agent_id, ip, incident.id, reason, _ACTOR)
            await db.commit()
        except Exception as exc:  # noqa: BLE001 - surface the service's own message, do not crash the loop
            await db.rollback()
            detail = getattr(exc, "detail", None) or type(exc).__name__
            await bot.answer_callback(cq["id"], str(detail)[:190], show_alert=True)
            return
    status = getattr(block, "status", "PENDING_APPROVAL")
    await bot.answer_callback(cq["id"], f"Đã tạo yêu cầu chặn {ip} (chờ duyệt)")
    await bot.send_message(
        admin_chat_id,
        (f"⏳ <b>Đã tạo yêu cầu chặn IP</b> <code>{_esc(ip)}</code>\n"
         f"Trạng thái: {_esc(status)} — cần duyệt.\n"
         f"Vào Dashboard → Access Control để <b>Duyệt</b> hoặc <b>Từ chối</b>.\n"
         f"Mã sự cố: <code>{_esc(incident_id)}</code>"))


async def handle_callback(session_factory, bot: TelegramBot, cq: Dict[str, Any], admin_chat_id: str) -> bool:
    """Dispatch one callback_query. Returns True if it was ours to act on (admin + known action)."""
    if _callback_chat_id(cq) != str(admin_chat_id):
        logger.info("Telegram: ignoring callback from a non-admin chat")
        return False
    data = cq.get("data") or ""
    action, _, incident_id = data.partition(":")
    if not incident_id or action not in ("a", "b"):
        await bot.answer_callback(cq.get("id", ""), "")
        return False
    if action == "a":
        await _handle_analyze(session_factory, bot, cq, admin_chat_id, incident_id)
    else:
        await _handle_block(session_factory, bot, cq, admin_chat_id, incident_id)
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
        # plain messages are consumed (offset advances) but otherwise ignored

    if updates:
        async with session_factory() as db:
            rt = await _runtime(db)
            rt.update_offset = max_update_id + 1  # ack everything up to here
            await db.commit()
    return handled
