"""Manager ghi nhận Agent đang đi đường nào (nội bộ qua cổng TLS của Nginx, hay công khai qua Cloudflare) từ header do
Nginx gắn, không tin lời Agent tự khai.

SQLite riêng trong tmp_path; không đụng larpdb thật.
"""
import hashlib
import json
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from fastapi import WebSocketDisconnect
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.initializers.init_db import ensure_presence_path_column
from app.models.agent import Agent
from app.models.agent_presence import AgentPresence
from app.models.base import Base
from app.schemas.enums import AgentStatus
from app.services.core import presence, topology
from app.services.response import containment
from app.websocket import agent_ws
from app.websocket.connection_manager import connection_manager

AGENT, TOKEN = "agent-lab-01", "t" * 40


# ── đường của kết nối: chỉ header của Nginx quyết định ──────────────────────────────────
@pytest.mark.parametrize("headers, expected", [
    ({"x-larp-path": "lan"}, "lan"),
    ({"x-larp-path": " LAN "}, "lan"),
    ({"x-larp-path": "lan", "cf-ray": "abc"}, "lan"),
    ({"cf-ray": "8f0-SIN"}, "public"),
    ({"cf-connecting-ip": "198.51.100.4"}, "public"),
    ({"x-larp-path": "public"}, "other"),          # chỉ giá trị "lan" từ khối TLS nội bộ mới có nghĩa
    ({"x-real-ip": "172.18.0.1"}, "other"),
    ({}, "other"),
])
def test_connection_path_comes_from_the_nginx_headers(headers, expected):
    assert agent_ws.connection_path(headers) == expected


@pytest_asyncio.fixture
async def factory(tmp_path, monkeypatch):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'path.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(settings, "NETWORK_AGENT_TOKENS", {AGENT: hashlib.sha256(TOKEN.encode()).hexdigest()})
    monkeypatch.setenv("LARP_SHARED_PRESENCE", "1")
    monkeypatch.setenv("LARP_MANAGER_ID", "manager")
    presence.reset_for_tests()
    for store in (connection_manager.active_connections, connection_manager.authenticated_connections,
                  connection_manager.connection_paths, containment.CAPABILITIES):
        store.pop(AGENT, None)
    async with maker() as session:
        session.add(Agent(id=AGENT, hostname="lab", ip_address="172.16.212.10", mac_address="00:00:00:00:00:01",
                          status=AgentStatus.ACTIVE, last_seen=datetime.now(timezone.utc)))
        await session.commit()
    yield maker
    presence.reset_for_tests()
    for store in (connection_manager.active_connections, connection_manager.authenticated_connections,
                  connection_manager.connection_paths, containment.CAPABILITIES):
        store.pop(AGENT, None)


async def _row(factory):
    async with factory() as session:
        return await session.get(AgentPresence, AGENT)


@pytest.mark.asyncio
async def test_presence_row_carries_the_path_of_the_current_connection(factory, monkeypatch):
    await presence.register(factory, AGENT, path="public")
    assert (await _row(factory)).conn_path == "public"
    monkeypatch.setenv("LARP_MANAGER_ID", "manager2")           # Agent nối lại qua đường nội bộ, vào Manager kia
    await presence.register(factory, AGENT, path="lan")
    row = await _row(factory)
    assert (row.manager_id, row.conn_path) == ("manager2", "lan")
    await presence.register(factory, AGENT)                     # lời gọi kiểu cũ không truyền đường: để rỗng
    assert (await _row(factory)).conn_path is None


def _socket(headers, messages, seen):
    ws = MagicMock()
    ws.query_params = {"agent_id": AGENT}
    ws.headers = {"x-larp-agent-token": TOKEN, **headers}
    ws.accept, ws.send_json, ws.close = AsyncMock(), AsyncMock(), AsyncMock()

    async def receive():
        if messages:
            return messages.pop(0)
        seen["ram"] = connection_manager.connection_paths.get(AGENT)       # lúc kết nối còn sống
        seen["row"] = getattr(await _row(seen["factory"]), "conn_path", None)
        raise WebSocketDisconnect()
    ws.receive_text = receive
    return ws


@pytest.mark.asyncio
@pytest.mark.parametrize("headers, expected", [
    ({"x-larp-path": "lan", "x-real-ip": "192.168.0.135"}, "lan"),
    ({"cf-ray": "8f0-SIN", "x-real-ip": "172.18.0.9"}, "public"),
    # Agent tự gửi tên đường trong tin nhắn hay tham số thì vô nghĩa: không có header của Nginx → không phải "lan"
    ({"x-real-ip": "172.18.0.9"}, "other"),
])
async def test_endpoint_records_the_path_while_connected_and_forgets_it_after(factory, monkeypatch, headers, expected):
    monkeypatch.setattr(agent_ws, "AsyncSessionLocal", factory)
    monkeypatch.setattr(agent_ws.network_service, "pull_network_command", AsyncMock(return_value=None))
    seen = {"factory": factory}
    heartbeat = json.dumps({"type": "HEARTBEAT", "payload": {
        "agent_id": AGENT, "hostname": "lab", "ip_address": "172.16.212.10", "mac_address": "00:00:00:00:00:01",
        "cpu": 1.0, "ram": 2.0, "disk": 3.0, "platform": "linux", "path": "lan",
        "timestamp": datetime.now(timezone.utc).isoformat()}})
    await agent_ws.agent_websocket_endpoint(_socket(headers, [heartbeat], seen))
    assert seen["ram"] == expected and seen["row"] == expected
    assert AGENT not in connection_manager.connection_paths and await _row(factory) is None


# ── cột mới chỉ được thêm, cho phép rỗng ────────────────────────────────────────────────
def test_the_path_column_is_added_to_an_older_table_without_touching_its_rows(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE agent_presence (agent_id VARCHAR(64) PRIMARY KEY, manager_id VARCHAR(64) "
                                "NOT NULL, conn_epoch BIGINT NOT NULL, connected_at DATETIME NOT NULL, capabilities JSON)"))
        connection.execute(text("INSERT INTO agent_presence VALUES ('a1', 'manager', 7, '2026-12-25 12:00:00', NULL)"))
        ensure_presence_path_column(connection)
        ensure_presence_path_column(connection)                 # chạy lại không lỗi
        columns = {c["name"]: c for c in inspect(connection).get_columns("agent_presence")}
        assert columns["conn_path"]["nullable"] is True and len(columns) == 6
        assert connection.execute(text("SELECT manager_id, conn_epoch, conn_path FROM agent_presence")).all() == \
            [("manager", 7, None)]


def test_no_table_yet_is_left_to_create_all(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'empty.db'}")
    with engine.begin() as connection:
        ensure_presence_path_column(connection)
        assert not inspect(connection).has_table("agent_presence")


# ── API topology: phần danh sách Agent có đường đi ──────────────────────────────────────
def _assemble(mode, agent, **extra):
    local = {"ok": True, "checked_at": "2026-12-25T13:00:00+00:00", "db_role": "primary", "postgres": True,
             "incidents": 1, "replication": None, "lock_holder_addr": None, "agents": [agent], "failover_events": []}
    members = [{"name": "manager", "role": "web", "alive": True, "response_ms": 1, "checked_at": "x", "self": True}]
    if mode == "ha":
        members.append({"name": "manager2", "role": "web", "alive": extra.pop("manager2_alive", True),
                        "response_ms": 1, "checked_at": "x"})
    return topology.assemble(node="main", mode=mode, manager_id="manager", background_mode="on",
                             version={"commit": None, "recorded_at": None}, members=members, local=local,
                             peer={"configured": False}, **extra)["agents"][0]


BASE = {"id": "victim", "hostname": "victim", "status": "active", "presence_manager": None, "presence_path": None,
        "connected_at": None, "last_seen": "2026-12-25T13:00:00+00:00", "heartbeat_age_seconds": 2.0, "fresh": True}


def test_single_manager_reports_the_path_from_its_own_connections():
    agent = _assemble("single", BASE, connected_here={"victim"}, connected_paths={"victim": "lan"})
    assert agent["path"] == "lan" and "nội bộ" in agent["path_label"] and agent["connected"] is True
    agent = _assemble("single", BASE, connected_here={"victim"}, connected_paths={"victim": "public"})
    assert agent["path"] == "public" and "Cloudflare" in agent["path_label"]
    agent = _assemble("single", BASE, connected_here=set(), connected_paths={"victim": "lan"})
    assert agent["path"] is None and agent["path_label"] is None       # không nối thì không có đường


def test_ha_mode_reports_the_path_stored_with_the_presence_row():
    row = {**BASE, "presence_manager": "manager2", "presence_path": "lan"}
    assert _assemble("ha", row)["path"] == "lan"
    assert _assemble("ha", {**row, "presence_path": None})["path"] is None          # dòng cũ, chưa có cột
    assert _assemble("ha", {**row, "fresh": False})["path"] is None                 # heartbeat cũ: không còn nối
    assert _assemble("ha", row, manager2_alive=False)["path"] is None               # Manager giữ nó đã chết
    assert _assemble("ha", {**row, "presence_path": "<script>"})["path"] is None    # giá trị lạ không được hiện


@pytest.mark.asyncio
async def test_local_facts_read_the_path_column(factory):
    await presence.register(factory, AGENT, path="lan")
    facts = await topology.local_facts(factory, shared=True)
    assert facts["agents"][0]["presence_path"] == "lan"
