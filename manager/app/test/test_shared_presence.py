"""Danh sách Agent đang nối dùng chung giữa nhiều Manager (LARP_SHARED_PRESENCE).

SQLite riêng trong tmp_path — không bao giờ đụng larpdb thật. Mỗi ca thử giả làm hai Manager bằng cách đổi
LARP_MANAGER_ID giữa các lời gọi.
"""
import hashlib
import json
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from fastapi import WebSocketDisconnect
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.models.agent import Agent
from app.models.agent_presence import AgentPresence
from app.models.base import Base
from app.models.command import Command
from app.schemas.enums import AgentStatus, CommandStatus
from app.services.core import presence
from app.services.core.command_dispatcher import CommandDispatcher
from app.services.response import access_control, containment
from app.websocket import agent_ws
from app.websocket.connection_manager import connection_manager

pytestmark = pytest.mark.asyncio

AGENT, TOKEN = "agent-lab-01", "t" * 40


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@pytest_asyncio.fixture
async def factory(tmp_path, monkeypatch):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'presence.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(settings, "NETWORK_AGENT_TOKENS", {AGENT: digest(TOKEN)})
    monkeypatch.setenv("LARP_SHARED_PRESENCE", "1")
    monkeypatch.setenv("LARP_MANAGER_ID", "manager")
    presence.reset_for_tests()
    connection_manager.active_connections.pop(AGENT, None)
    connection_manager.authenticated_connections.pop(AGENT, None)
    containment.CAPABILITIES.pop(AGENT, None)
    async with maker() as session:
        session.add(Agent(id=AGENT, hostname="lab", ip_address="172.16.212.10", mac_address="00:00:00:00:00:01",
                          status=AgentStatus.ACTIVE, last_seen=datetime.now(timezone.utc)))
        await session.commit()
    yield maker
    presence.reset_for_tests()
    connection_manager.active_connections.pop(AGENT, None)
    connection_manager.authenticated_connections.pop(AGENT, None)
    containment.CAPABILITIES.pop(AGENT, None)
    await engine.dispose()


async def _row(factory):
    async with factory() as session:
        return (await session.execute(select(AgentPresence).where(AgentPresence.agent_id == AGENT))).scalar_one_or_none()


async def _set_last_seen(factory, seconds_ago):
    async with factory() as session:
        agent = await session.get(Agent, AGENT)
        agent.last_seen = datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)
        await session.commit()


# ── cờ tắt: chỉ đọc RAM, không chạm cơ sở dữ liệu ────────────────────────────────────────────────────────────────
async def test_flag_off_reads_only_local_memory(factory, monkeypatch):
    monkeypatch.setenv("LARP_SHARED_PRESENCE", "1")
    await presence.register(factory, AGENT)
    presence.reset_for_tests()                       # như thể dòng do Manager khác ghi
    await presence.refresh_once(factory)
    assert presence.is_online(AGENT) is True         # bật cờ: thấy qua cơ sở dữ liệu
    monkeypatch.delenv("LARP_SHARED_PRESENCE")
    assert presence.shared() is False
    assert presence.is_online(AGENT) is False        # tắt cờ: không có trong RAM của Manager này → offline, như trước
    assert access_control.online(AGENT) is False and containment.online(AGENT) is False
    connection_manager.authenticated_connections[AGENT] = object()
    assert access_control.online(AGENT) is True and containment.online(AGENT) is True
    assert presence.start(factory) is None           # tắt cờ: không có vòng làm mới nào chạy


# ── mục 3: chỉ xóa dòng của chính kết nối đó ─────────────────────────────────────────────────────────────────────
async def test_unregister_only_deletes_own_row(factory, monkeypatch):
    first = await presence.register(factory, AGENT)                     # Manager 1 giữ Agent
    monkeypatch.setenv("LARP_MANAGER_ID", "manager2")
    second = await presence.register(factory, AGENT)                    # Agent nối sang Manager 2
    assert second > first
    row = await _row(factory)
    assert (row.manager_id, row.conn_epoch) == ("manager2", second)

    monkeypatch.setenv("LARP_MANAGER_ID", "manager")                    # Manager 1 giờ mới thấy kết nối cũ đóng
    assert await presence.unregister(factory, AGENT, first) is False
    row = await _row(factory)
    assert row is not None and (row.manager_id, row.conn_epoch) == ("manager2", second)   # dòng của Manager 2 còn nguyên

    assert await presence.unregister(factory, AGENT, second) is False   # đúng epoch nhưng sai Manager: vẫn không xóa
    monkeypatch.setenv("LARP_MANAGER_ID", "manager2")
    assert await presence.unregister(factory, AGENT, second) is True
    assert await _row(factory) is None


async def test_epoch_keeps_growing_after_the_row_was_deleted(factory):
    first = await presence.register(factory, AGENT)
    assert await presence.unregister(factory, AGENT, first) is True
    second = await presence.register(factory, AGENT)
    third = await presence.register(factory, AGENT)     # nối lại ngay trong cùng mili giây vẫn phải lớn hơn
    assert first < second < third


# ── mục 4: thế nào là "đang nối" ─────────────────────────────────────────────────────────────────────────────────
async def test_online_needs_row_fresh_heartbeat_and_enrolment(factory, monkeypatch):
    await presence.refresh_once(factory)
    assert presence.is_online(AGENT) is False                           # chưa có dòng presence

    await presence.register(factory, AGENT)
    presence._local_epochs.clear()                                      # Manager đang hỏi không phải Manager giữ Agent
    await presence.refresh_once(factory)
    assert presence.is_online(AGENT) is True and access_control.online(AGENT) is True
    assert presence.holder(AGENT) == "manager"

    await _set_last_seen(factory, 16)                                   # quá 15 giây không có heartbeat
    await presence.refresh_once(factory)
    assert presence.is_online(AGENT) is False

    await _set_last_seen(factory, 3)
    await presence.refresh_once(factory)
    assert presence.is_online(AGENT) is True
    monkeypatch.setattr(settings, "NETWORK_AGENT_TOKENS", {})          # token bị gỡ khỏi NETWORK_AGENT_TOKENS
    assert presence.is_online(AGENT) is False


async def test_local_memory_is_enough_without_a_fresh_snapshot(factory):
    connection_manager.authenticated_connections[AGENT] = object()
    assert presence.is_online(AGENT) is True


async def test_database_error_clears_the_snapshot(factory):
    await presence.register(factory, AGENT)
    presence._local_epochs.clear()
    await presence.refresh_once(factory)
    assert presence.is_online(AGENT) is True

    def broken():
        raise RuntimeError("database is gone")

    await presence.refresh_once(broken)
    assert presence._snapshot == {} and presence.is_online(AGENT) is False


async def test_stale_snapshot_is_not_trusted(factory, monkeypatch):
    await presence.register(factory, AGENT)
    presence._local_epochs.clear()
    await presence.refresh_once(factory)
    assert presence.is_online(AGENT) is True
    monkeypatch.setattr(presence, "_snapshot_at", time.monotonic() - presence.SNAPSHOT_MAX_AGE - 1)   # vòng làm mới đã chết
    assert presence.is_online(AGENT) is False


async def test_capabilities_reach_the_other_manager_and_are_not_rewritten_every_heartbeat(factory, monkeypatch):
    await presence.register(factory, AGENT)
    containment.record_capabilities(AGENT, ["block_ip", "inspect_file"])
    assert AGENT in presence._dirty_caps
    await presence.refresh_once(factory)
    assert AGENT not in presence._dirty_caps
    assert sorted((await _row(factory)).capabilities["items"]) == ["block_ip", "inspect_file"]

    containment.record_capabilities(AGENT, ["inspect_file", "block_ip"])     # heartbeat sau báo y hệt
    assert AGENT not in presence._dirty_caps                                 # → không ghi lại

    containment.CAPABILITIES.pop(AGENT, None)                                # Manager kia: RAM không có gì
    presence._local_epochs.clear()
    assert containment.capable(AGENT, "inspect_file") is True
    assert "block_ip" in containment.capabilities_of(AGENT)["items"]
    monkeypatch.delenv("LARP_SHARED_PRESENCE")
    assert containment.capable(AGENT, "inspect_file") is False               # tắt cờ: chỉ RAM, như trước


# ── mục 6: quyền sở hữu kết nối ──────────────────────────────────────────────────────────────────────────────────
async def test_owns_follows_the_current_connection(factory, monkeypatch):
    first = await presence.register(factory, AGENT)
    async with factory() as session:
        assert await presence.owns(session, AGENT, first) is True
        assert await presence.owns(session, AGENT, None) is False
    monkeypatch.setenv("LARP_MANAGER_ID", "manager2")
    second = await presence.register(factory, AGENT)
    async with factory() as session:
        assert await presence.owns(session, AGENT, second) is True
    monkeypatch.setenv("LARP_MANAGER_ID", "manager")
    async with factory() as session:
        assert await presence.owns(session, AGENT, first) is False           # Manager 1 giữ kết nối đã bị thay
        assert await presence.owns(session, AGENT, second) is False          # epoch đúng nhưng không phải Manager này
    monkeypatch.setenv("LARP_MANAGER_ID", "manager2")
    await presence.unregister(factory, AGENT, second)
    async with factory() as session:
        assert await presence.owns(session, AGENT, second) is False          # không còn dòng → không phải chủ


def _heartbeat():
    return json.dumps({"type": "HEARTBEAT", "payload": {
        "agent_id": AGENT, "hostname": "lab", "ip_address": "172.16.212.10", "mac_address": "00:00:00:00:00:01",
        "cpu": 1.0, "ram": 2.0, "disk": 3.0, "platform": "linux", "timestamp": datetime.now(timezone.utc).isoformat()}})


def _socket(messages):
    ws = MagicMock()
    ws.query_params = {"agent_id": AGENT}
    ws.headers = {"x-larp-agent-token": TOKEN}
    ws.accept, ws.send_json, ws.close = AsyncMock(), AsyncMock(), AsyncMock()
    ws.receive_text = AsyncMock(side_effect=[*messages, WebSocketDisconnect()])
    return ws


async def _add_pending_command(factory):
    async with factory() as session:
        session.add(Command(id="cmd_1", agent_id=AGENT, action="collect_process_evidence",
                            payload={"confirmed": True, "action_id": "act_1"}, status=CommandStatus.PENDING,
                            max_retries=0))
        await session.commit()


async def _command_status(factory):
    async with factory() as session:
        return (await session.get(Command, "cmd_1")).status


async def test_current_connection_gets_its_pending_command(factory, monkeypatch):
    monkeypatch.setattr(agent_ws, "AsyncSessionLocal", factory)
    monkeypatch.setattr(agent_ws.network_service, "pull_network_command", AsyncMock(return_value=None))
    await _add_pending_command(factory)
    ws = _socket([_heartbeat()])
    await agent_ws.agent_websocket_endpoint(ws)
    sent = ws.send_json.call_args.args[0]
    assert [c["command_id"] for c in sent["pending_commands"]] == ["cmd_1"]
    assert await _command_status(factory) == CommandStatus.SENT
    assert await _row(factory) is None                         # kết nối đóng → dòng của chính nó đã được xóa


async def test_superseded_connection_is_closed_and_gets_nothing(factory, monkeypatch):
    """Manager 1 còn giữ kết nối cũ trong khi Agent đã nối sang Manager 2: không lấy lệnh, không gửi gì, đóng."""
    monkeypatch.setattr(agent_ws, "AsyncSessionLocal", factory)
    monkeypatch.setattr(agent_ws.network_service, "pull_network_command", AsyncMock(return_value=None))
    await _add_pending_command(factory)
    takeover = {}

    async def register_then_lose(session_factory, agent_id, **_kwargs):
        epoch = await real_register(session_factory, agent_id)          # Manager 1 ghi dòng của mình…
        monkeypatch.setenv("LARP_MANAGER_ID", "manager2")
        takeover["epoch"] = await real_register(session_factory, agent_id)   # …rồi Agent nối sang Manager 2
        monkeypatch.setenv("LARP_MANAGER_ID", "manager")
        return epoch

    real_register = presence.register
    monkeypatch.setattr(presence, "register", register_then_lose)
    ws = _socket([_heartbeat()])
    await agent_ws.agent_websocket_endpoint(ws)

    ws.send_json.assert_not_called()
    ws.close.assert_awaited_with(code=1012)
    assert await _command_status(factory) == CommandStatus.PENDING        # lệnh vẫn chờ Manager đang giữ Agent thật
    row = await _row(factory)
    assert (row.manager_id, row.conn_epoch) == ("manager2", takeover["epoch"])   # dòng của Manager 2 không bị xóa nhầm
    assert AGENT not in connection_manager.authenticated_connections


# ── mục 7: một lệnh chỉ được nhận một lần ────────────────────────────────────────────────────────────────────────
async def test_two_managers_cannot_both_claim_one_command(factory):
    await _add_pending_command(factory)
    dispatcher_one, dispatcher_two = CommandDispatcher(), CommandDispatcher()
    async with factory() as one, factory() as two:
        stale = await two.get(Command, "cmd_1")                 # Manager 2 đã đọc thấy PENDING…
        assert stale.status == CommandStatus.PENDING
        got = await dispatcher_one.pull_pending_commands(AGENT, one)
        await one.commit()                                      # …thì Manager 1 nhận và ghi SENT
        assert [c.id for c in got] == ["cmd_1"]
        assert await dispatcher_two._claim(two, stale) is False # Manager 2 nhận 0 dòng → không gửi
        assert stale.status == CommandStatus.PENDING
        await two.rollback()
    async with factory() as three:
        assert await dispatcher_two.pull_pending_commands(AGENT, three) == []
    assert await _command_status(factory) == CommandStatus.SENT


async def test_flag_off_keeps_the_old_pickup_path(factory, monkeypatch):
    monkeypatch.delenv("LARP_SHARED_PRESENCE")
    await _add_pending_command(factory)
    dispatcher = CommandDispatcher()
    dispatcher._claim = AsyncMock(side_effect=AssertionError("tắt cờ thì không được dùng đường nhận lệnh mới"))
    async with factory() as session:
        got = await dispatcher.pull_pending_commands(AGENT, session)
        await session.commit()
    assert [c.id for c in got] == ["cmd_1"] and got[0].status == CommandStatus.SENT
    assert await _command_status(factory) == CommandStatus.SENT


# ── tắt cho sạch: không để thao tác cơ sở dữ liệu bị cắt ngang ───────────────────────────────────────────────────
async def test_stop_lets_the_refresh_loop_finish_instead_of_cutting_it(factory):
    import asyncio
    task = presence.start(factory)
    await asyncio.sleep(0.1)
    assert not task.done()
    await presence.stop()
    assert task.done() and not task.cancelled()     # tự thoát sau khi làm xong lượt đang dở, không bị hủy ngang


async def test_presence_row_is_removed_even_when_the_endpoint_is_cancelled_at_disconnect(factory, monkeypatch):
    """Manager tắt lúc Agent còn nối: endpoint bị hủy đúng lúc dọn dẹp. Dòng presence vẫn phải được xóa và kết nối
    cơ sở dữ liệu vẫn phải được trả về (trước đây thao tác bị cắt ngang, để lại một kết nối đóng dở)."""
    import asyncio
    monkeypatch.setattr(agent_ws, "AsyncSessionLocal", factory)
    monkeypatch.setattr(agent_ws.network_service, "pull_network_command", AsyncMock(return_value=None))
    release = asyncio.Event()
    real_unregister = presence.unregister

    async def slow_unregister(*args):
        await release.wait()                        # giữ bước dọn dẹp lại để hủy endpoint đúng lúc này
        return await real_unregister(*args)

    monkeypatch.setattr(presence, "unregister", slow_unregister)
    endpoint = asyncio.create_task(agent_ws.agent_websocket_endpoint(_socket([_heartbeat()])))
    for _ in range(200):
        await asyncio.sleep(0.01)
        if await _row(factory) is not None and not connection_manager.active_connections.get(AGENT):
            break
    assert await _row(factory) is not None          # endpoint đang đứng ở bước dọn dẹp
    endpoint.cancel()
    await asyncio.gather(endpoint, return_exceptions=True)
    release.set()
    for _ in range(200):
        await asyncio.sleep(0.01)
        if await _row(factory) is None:
            break
    assert await _row(factory) is None
