"""Telegram incident-alert bot tests. Fully offline: the Telegram API is an httpx.MockTransport, the DB is
in-memory sqlite (StaticPool so every session shares one DB), and no real token is ever used.

Covers the spec's checks: new incident -> message with 2 buttons; no duplicate on re-poll; cutoff skips
pre-existing incidents; Analyze reads the stored analysis; Block creates a PENDING_APPROVAL request via the
existing access_control path; a press from a non-admin chat is ignored; and the token never reaches a log.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.models.base import Base
from app.models.agent import Agent
from app.models.incident import Incident
from app.models.ai_analysis import AIAnalysis
from app.models.ip_block import IpBlock
from app.models.telegram import TelegramRuntime, TelegramSentIncident
from app.schemas.enums import IncidentSeverity, IncidentStatus
from app.services.response import access_control as ac
from app.services.telegram import alerts
from app.services.telegram.bot import TelegramBot, _safe_err

ADMIN = "999001"
OTHER = "424242"
FAKE_TOKEN = "SEKRET123:AAH-never-log-me"


def _now():
    return datetime.now(timezone.utc)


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


async def test_block_button_creates_pending_request_via_existing_path(sf):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    fake = FakeTelegram()

    ok = await alerts.handle_callback(sf, fake.bot(), _callback("inc_b", ADMIN, action="b"), ADMIN)

    assert ok is True
    async with sf() as s:
        blocks = list((await s.scalars(select(IpBlock))).all())
    assert len(blocks) == 1
    b = blocks[0]
    assert b.target_ip == "192.168.0.128"
    assert b.status == "PENDING_APPROVAL"           # confirmation step kept: still needs admin approval
    assert b.requested_by == "telegram:admin"
    assert b.incident_id == "inc_b"
    assert fake.answered and "chờ duyệt" in " ".join(a.get("text", "") for a in fake.answered)
    assert any("Duyệt" in m["text"] for m in fake.sent)


async def test_block_button_idempotent_no_second_block(sf):
    await _seed_agent(sf)
    await _seed_incident(sf, "inc_b", source_ip="192.168.0.128")
    fake = FakeTelegram()
    bot = fake.bot()

    await alerts.handle_callback(sf, bot, _callback("inc_b", ADMIN, action="b", cq_id="c1"), ADMIN)
    await alerts.handle_callback(sf, bot, _callback("inc_b", ADMIN, action="b", cq_id="c2"), ADMIN)

    async with sf() as s:
        count = await s.scalar(select(func.count()).select_from(IpBlock))
    assert count == 1  # request_block returns the existing pending block, no duplicate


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
