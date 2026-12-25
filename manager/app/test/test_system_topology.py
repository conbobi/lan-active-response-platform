"""Trang "Máy chủ và dự phòng": API chỉ đọc, chỉ Quản trị viên, không lộ bí mật, đúng ở cả ba trạng thái
(một Manager, chia tải, máy AWS đang là máy chính)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.config import settings
from app.core.database import get_db
from app.core.deps import get_session
from app.main import app
from app.models.agent import Agent, AgentStatus
from app.models.agent_presence import AgentPresence
from app.models.base import Base
from app.models.failover_event import FailoverEvent
from app.models.incident import Incident
from app.services.auth.auth_service import create_soc_user, login_rate_limiter
from app.services.core import topology

JWT_KEY = "unit-test-jwt-signing-key-32-chars-minimum!!"
SECRET = "s3cr3t-repl-pass-do-not-leak"
NOW = datetime.now(timezone.utc)
VERSION = {"commit": "abc1234", "recorded_at": None}


def _local(**over):
    base = {"ok": True, "checked_at": "2026-12-25T13:00:00+00:00", "postgres": True, "db_role": "primary",
            "incidents": 235,
            "replication": {"state": "streaming", "sync_state": "async", "lag_bytes": 0, "replay_lag_ms": "127"},
            "agents": [{"id": "victim", "hostname": "victim", "status": "active", "presence_manager": None,
                        "connected_at": None, "last_seen": "2026-12-25T13:00:00+00:00",
                        "heartbeat_age_seconds": 2.0, "fresh": True}],
            "failover_events": []}
    base.update(over)
    return base


def _peer(**over):
    base = {"configured": True, "reachable": True, "checked_at": "2026-12-25T13:00:00+00:00", "db_role": "standby",
            "connect_ms": 700, "app_connections": 0, "incidents": 235, "incidents_basis": "wal_position"}
    base.update(over)
    return base


def _member(name, role="web", alive=True):
    return {"name": name, "role": role, "alive": alive, "response_ms": 3 if alive else None,
            "checked_at": "2026-12-25T13:00:00+00:00"}


# --------------------------------------------------------------------------------- ba trạng thái (hàm ghép thuần)

def test_single_manager_shows_one_manager_and_no_manager2_or_worker():
    out = topology.assemble(node="main", mode="single", manager_id="c0ffee", background_mode="on", version=VERSION,
                            members=[{**_member("c0ffee"), "self": True}], local=_local(), peer=_peer(),
                            connected_here={"victim"})
    assert [m["name"] for m in out["members"]] == ["c0ffee"]
    assert out["members"][0]["state"] == "running" and out["members"][0]["self"] is True
    assert out["node"]["mode"] == "single" and out["node"]["db_role"] == "primary"
    assert out["background"]["mode"] == "in_manager" and out["background"]["state"] == "running"
    assert out["agents"][0]["manager"] == "c0ffee" and out["agents"][0]["connected"] is True
    assert out["agents"][0]["connected_at"] is None            # một Manager không ghi giờ nối: không bịa
    assert out["replication"]["state"] == "running" and out["replication"]["lag_bytes"] == 0
    assert out["replication"]["replay_lag_ms"] == 127 and out["replication"]["sync_state"] == "async"
    assert out["peer"]["db_role"] == "standby" and out["peer"]["manager_state"] == "off_ready"
    assert out["primary"] == {"node": "main", "label": "Máy LAN (laptop)", "state": "running"}
    assert out["incidents"] == {"local": 235, "peer": 235, "peer_basis": "wal_position"}


def test_ha_mode_shows_two_managers_and_worker_with_presence_and_lock_holder():
    local = _local(agents=[{"id": "victim", "hostname": "victim", "status": "active", "presence_manager": "manager2",
                            "connected_at": "2026-12-25T12:59:15+00:00", "last_seen": "2026-12-25T13:00:00+00:00",
                            "heartbeat_age_seconds": 1.0, "fresh": True}])
    out = topology.assemble(node="main", mode="ha", manager_id="manager", background_mode="off", version=VERSION,
                            members=[_member("manager"), _member("manager2"), _member("worker", "background")],
                            local=local, peer=_peer(), lock_holder="worker")
    assert [(m["name"], m["role"], m["state"]) for m in out["members"]] == [
        ("manager", "web", "running"), ("manager2", "web", "running"), ("worker", "background", "running")]
    assert [m["self"] for m in out["members"]] == [True, False, False]
    assert out["background"] == {"mode": "lock", "holder": "worker", "state": "running",
                                 "detail": "worker đang giữ khóa việc nền"}
    agent = out["agents"][0]
    assert agent["manager"] == "manager2" and agent["connected"] and agent["connected_at"] and agent["heartbeat"] == "tươi"


def test_a_killed_manager_turns_red_and_a_stale_heartbeat_is_not_connected():
    local = _local(agents=[{"id": "victim", "hostname": "victim", "status": "dead", "presence_manager": "manager2",
                            "connected_at": "2026-12-25T12:59:15+00:00", "last_seen": "2026-12-25T12:58:00+00:00",
                            "heartbeat_age_seconds": 120.0, "fresh": False}])
    out = topology.assemble(node="main", mode="ha", manager_id="manager", background_mode="off", version=VERSION,
                            members=[_member("manager"), _member("manager2", alive=False),
                                     _member("worker", "background")], local=local, peer=_peer(), lock_holder=None)
    assert out["members"][1]["state"] == "error" and out["members"][1]["response_ms"] is None
    assert out["background"]["state"] == "error"               # không ai giữ khóa việc nền
    assert out["agents"][0]["connected"] is False and out["agents"][0]["heartbeat"] == "cũ"


def test_when_aws_is_the_primary_the_page_names_aws_as_primary_and_the_laptop_as_the_other_machine():
    out = topology.assemble(node="aws", mode="single", manager_id="aws-manager", background_mode="on",
                            version=VERSION, members=[{**_member("aws-manager"), "self": True}],
                            local=_local(), peer=_peer(db_role="standby"), connected_here=set())
    assert out["node"]["label"] == "Máy AWS" and out["node"]["db_role"] == "primary"
    assert out["primary"]["node"] == "aws" and out["primary"]["label"] == "Máy AWS"
    assert out["peer"]["name"] == "main" and out["peer"]["label"] == "Máy LAN (laptop)"
    assert out["peer"]["db_role"] == "standby" and out["peer"]["manager_state"] == "off_ready"
    assert len(out["members"]) == 1                              # máy AWS luôn là một Manager


def test_aws_primary_while_the_laptop_is_off_is_unknown_not_green_and_has_no_numbers():
    out = topology.assemble(node="aws", mode="single", manager_id="aws-manager", background_mode="on",
                            version=VERSION, members=[{**_member("aws-manager"), "self": True}],
                            local=_local(replication=None),
                            peer={"configured": True, "reachable": False, "checked_at": "2026-12-25T13:00:00+00:00"})
    assert out["peer"]["state"] == "unknown" and out["peer"]["manager_state"] == "unknown"
    assert out["peer"]["db_role"] is None and out["peer"]["connect_ms"] is None
    assert out["peer"]["detail"] == "không hỏi được" and out["peer"]["checked_at"]
    assert out["incidents"]["peer"] is None                      # không hiện số cũ như số mới
    assert out["replication"]["state"] == "error" and out["replication"]["lag_bytes"] is None
    assert out["primary"]["node"] == "aws"


def test_two_primaries_is_an_error_never_green():
    out = topology.assemble(node="main", mode="single", manager_id="m", background_mode="on", version=VERSION,
                            members=[{**_member("m"), "self": True}], local=_local(replication=None),
                            peer=_peer(db_role="primary", app_connections=7, incidents=None, incidents_basis=None))
    assert out["peer"]["state"] == "error" and "CẢ HAI MÁY" in out["peer"]["detail"]
    assert out["primary"]["state"] == "error" and out["peer"]["manager_state"] == "running"


def test_local_database_not_answering_gives_unknown_everywhere_and_no_stale_numbers():
    out = topology.assemble(node="main", mode="ha", manager_id="manager", background_mode="off", version=VERSION,
                            members=[_member("manager")], local={"ok": False, "checked_at": "2026-12-25T13:00:00+00:00"},
                            peer=_peer())
    assert out["node"]["db_role"] is None and out["node"]["state"] == "unknown"
    assert out["replication"]["state"] == "unknown" and out["background"]["state"] == "unknown"
    assert out["agents"] == [] and out["incidents"]["local"] is None and out["primary"]["node"] is None


def test_no_peer_configured_is_shown_as_off_not_as_an_error():
    out = topology.assemble(node="main", mode="single", manager_id="m", background_mode="on", version=VERSION,
                            members=[{**_member("m"), "self": True}], local=_local(replication=None),
                            peer={"configured": False})
    assert out["peer"]["state"] == "off_ready" and out["replication"]["state"] == "off_ready"


def test_members_come_from_the_environment_not_from_code(monkeypatch):
    monkeypatch.delenv("LARP_CLUSTER_MEMBERS", raising=False)
    assert topology.members_config() == []
    monkeypatch.setenv("LARP_CLUSTER_MEMBERS", "manager:web, manager2:web ,worker:background,bad name:web,,x")
    assert topology.members_config() == [{"name": "manager", "role": "web"}, {"name": "manager2", "role": "web"},
                                         {"name": "worker", "role": "background"}, {"name": "x", "role": "web"}]


def test_code_version_only_returns_a_commit_hash(monkeypatch):
    monkeypatch.setenv("LARP_COMMIT", "b5376cf")
    assert topology.code_version()["commit"] == "b5376cf"
    monkeypatch.setenv("LARP_COMMIT", "postgresql://user:pw@host/db")
    assert topology.code_version() == {"commit": None, "recorded_at": None}


# ----------------------------------------------------------------------------------------- đọc cơ sở dữ liệu

@pytest.fixture
async def lab(tmp_path, monkeypatch):
    login_rate_limiter.reset()
    topology.reset_cache()
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'topology.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as db:
        db.add(Agent(id="victim", hostname="victim", ip_address="192.0.2.10", mac_address="00:00:00:00:00:01",
                     status=AgentStatus.ACTIVE, last_seen=NOW))
        db.add(Agent(id="old", hostname="old", ip_address="192.0.2.11", mac_address="00:00:00:00:00:02",
                     status=AgentStatus.DEAD, last_seen=NOW - timedelta(days=3), decommissioned_at=NOW))
        db.add(AgentPresence(agent_id="victim", manager_id="manager2", conn_epoch=5, connected_at=NOW))
        db.add(Incident(id="inc_1", title="t", risk_score=50, agent_id="victim"))
        for n in range(12):
            db.add(FailoverEvent(id=f"e{n:02d}", occurred_at=NOW - timedelta(hours=n), direction="to_aws",
                                 web_outage_seconds=44.0 if n == 0 else None, incidents_before=228,
                                 incidents_after=228, note="nhập từ nhật ký nghiệm thu"))
        await db.commit()
        await create_soc_user(db, username="soc-admin", password="AdminPassword!123", role="admin")
        await create_soc_user(db, username="soc-analyst", password="AnalystPass!123", role="analyst",
                              agent_scopes=["victim"])

    async def dependency():
        async with factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    async def alive(name, host):
        return {"name": name, "alive": True, "response_ms": 2, "checked_at": "2026-12-25T13:00:00+00:00"}

    monkeypatch.setattr(topology, "probe_member", alive)
    monkeypatch.setattr(settings, "JWT_SECRET_KEY", JWT_KEY)
    monkeypatch.setattr(settings, "JWT_KEY_ID", "v1")
    monkeypatch.setattr(settings, "JWT_PREVIOUS_KEYS", {})
    monkeypatch.setattr(settings, "NETWORK_OPERATORS", {})
    monkeypatch.setattr(settings, "NETWORK_LEGACY_ADMIN_TOKEN", None)
    monkeypatch.setattr(settings, "ALLOW_LEGACY_OPERATOR_TOKENS", False)
    for name in ("LARP_CLUSTER_MEMBERS", "LARP_SHARED_PRESENCE", "PEER_TAILSCALE_IP", "LARP_COMMIT"):
        monkeypatch.delenv(name, raising=False)
    app.dependency_overrides[get_db] = dependency
    app.dependency_overrides[get_session] = dependency
    try:
        yield TestClient(app), factory
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_session, None)
        topology.reset_cache()
        await engine.dispose()


def _token(client, username, password):
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


async def test_local_facts_read_agents_presence_and_the_ten_latest_failover_events(lab):
    _, factory = lab
    facts = await topology.local_facts(factory, shared=True)
    assert facts["ok"] and facts["db_role"] == "primary" and facts["incidents"] == 1
    assert [a["id"] for a in facts["agents"]] == ["victim"]          # Agent đã gỡ không hiện
    assert facts["agents"][0]["presence_manager"] == "manager2" and facts["agents"][0]["fresh"] is True
    assert len(facts["failover_events"]) == 10 and facts["failover_events"][0]["id"] == "e00"
    assert facts["failover_events"][0]["web_outage_seconds"] == 44.0
    assert facts["failover_events"][1]["web_outage_seconds"] is None  # chưa đo thì để trống, không điền số


async def test_peer_not_answering_is_reported_without_any_detail(lab, monkeypatch):
    _, factory = lab
    monkeypatch.setenv("PEER_TAILSCALE_IP", "100.64.0.9")
    monkeypatch.setenv("REPL_PASSWORD", SECRET)

    async def refuse():
        raise ConnectionRefusedError(f"could not connect: host=100.64.0.9 user=larp_repl password={SECRET}")

    facts = await topology.peer_facts(factory, ask=refuse)
    assert facts["configured"] and facts["reachable"] is False and facts["checked_at"]
    assert SECRET not in json.dumps(facts) and "100.64.0.9" not in json.dumps(facts)


async def test_peer_incident_count_is_never_guessed_when_it_cannot_be_derived(lab, monkeypatch):
    _, factory = lab
    monkeypatch.setenv("PEER_TAILSCALE_IP", "100.64.0.9")

    async def answer():
        return {"db_role": "standby", "lsn": "0/1", "app_connections": 0, "connect_ms": 12}

    facts = await topology.peer_facts(factory, ask=answer)          # SQLite: không có vị trí WAL để so
    assert facts["reachable"] and facts["db_role"] == "standby" and facts["incidents"] is None


async def test_snapshot_is_cached_for_a_few_seconds_at_most(lab, monkeypatch):
    _, factory = lab
    calls = {"local": 0}
    real = topology.local_facts

    async def counting(session_factory, shared):
        calls["local"] += 1
        return await real(session_factory, shared)

    monkeypatch.setattr(topology, "local_facts", counting)
    first = await topology.snapshot(factory)
    await topology.snapshot(factory)
    assert calls["local"] == 1 and first["node"]["mode"] == "single"
    assert 0 < topology.LOCAL_TTL <= 5 and 0 < topology.PEER_TTL <= 5
    assert topology.MEMBER_TIMEOUT <= 1 and topology.PEER_TIMEOUT <= 2


# ------------------------------------------------------------------------------------------------------- API

def test_api_refuses_anonymous_and_non_admin_callers(lab):
    client, _ = lab
    assert client.get("/api/v1/system/topology").status_code == 401
    assert client.get("/api/v1/system/topology", headers={"Authorization": "Bearer nope"}).status_code in (401, 403)
    analyst = _token(client, "soc-analyst", "AnalystPass!123")
    assert client.get("/api/v1/system/topology", headers=analyst).status_code == 403


def test_api_returns_the_state_to_an_admin_and_contains_no_secret(lab, monkeypatch):
    client, _ = lab
    monkeypatch.setenv("PEER_TAILSCALE_IP", "100.64.0.9")
    monkeypatch.setenv("REPL_PASSWORD", SECRET)
    monkeypatch.setenv("DATABASE_URL", f"postgresql+asyncpg://larp:{SECRET}@db:5432/larpdb")

    async def refuse():
        raise ConnectionRefusedError(f"password={SECRET}")

    monkeypatch.setattr(topology, "_ask_peer", refuse)
    response = client.get("/api/v1/system/topology", headers={**_token(client, "soc-admin", "AdminPassword!123"),
                                                              "X-Real-IP": "203.0.113.9", "CF-Ray": "abc"})
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    body = response.json()
    assert set(body) == {"generated_at", "node", "members", "background", "agents", "replication", "peer",
                         "incidents", "primary", "failover_events", "via"}
    assert body["via"] == {"nginx": True, "tunnel": True}
    assert len(body["members"]) == 1 and body["node"]["mode"] == "single"
    assert body["peer"]["state"] == "unknown" and len(body["failover_events"]) == 10
    raw = response.text.lower()
    for forbidden in (SECRET.lower(), "password", "postgresql", "token", "secret", "100.64.0.9", "jwt"):
        assert forbidden not in raw, forbidden


def test_the_topology_route_is_read_only(lab):
    client, _ = lab
    admin = {**_token(client, "soc-admin", "AdminPassword!123"), "X-LARP-CSRF": "1"}
    for verb in ("post", "put", "patch", "delete"):                 # kể cả Quản trị viên cũng không có thao tác ghi
        assert getattr(client, verb)("/api/v1/system/topology", headers=admin).status_code == 405, verb
        assert getattr(client, verb)("/api/v1/system/topology").status_code in (401, 403, 405), verb


async def test_single_manager_is_shown_by_its_service_name_not_the_container_id(lab, monkeypatch):
    _, factory = lab
    monkeypatch.delenv("LARP_MANAGER_ID", raising=False)
    out = await topology.snapshot(factory)
    assert out["node"]["mode"] == "single" and out["node"]["manager_id"] == "manager"
    assert [m["name"] for m in out["members"]] == ["manager"] and out["members"][0]["self"] is True


def test_an_agent_is_not_shown_connected_to_a_manager_that_is_dead():
    fresh = {"id": "victim", "hostname": "victim", "status": "active", "presence_manager": "manager",
             "connected_at": "2026-12-25T12:59:15+00:00", "last_seen": "2026-12-25T13:00:00+00:00",
             "heartbeat_age_seconds": 6.0, "fresh": True}
    out = topology.assemble(node="main", mode="ha", manager_id="manager2", background_mode="off", version=VERSION,
                            members=[_member("manager", alive=False), _member("manager2"),
                                     _member("worker", "background")], local=_local(agents=[fresh]), peer=_peer(),
                            lock_holder="worker")
    assert out["agents"][0]["manager"] == "manager" and out["agents"][0]["connected"] is False


async def test_one_silent_member_is_believed_at_once_but_several_are_asked_again(monkeypatch):
    calls = []
    answers = {"manager": [False], "manager2": [True], "worker": [True]}

    async def fake(name, host):
        calls.append(name)
        queue = answers[name]
        alive = queue.pop(0) if len(queue) > 1 else queue[0]
        return {"name": name, "alive": alive, "response_ms": 3 if alive else None, "checked_at": "t"}

    monkeypatch.setattr(topology, "probe_member", fake)
    targets = [("manager", "manager"), ("manager2", "manager2"), ("worker", "worker")]
    out = await topology.probe_members(targets)
    assert [r["alive"] for r in out] == [False, True, True] and calls == ["manager", "manager2", "worker"]

    calls.clear()
    answers.update({"manager": [False], "manager2": [False, True], "worker": [False, True]})   # lượt hỏi bị nghẽn
    out = await topology.probe_members(targets)
    assert [r["alive"] for r in out] == [False, True, True]
    assert calls == ["manager", "manager2", "worker", "manager", "manager2", "worker"]

    calls.clear()
    answers.update({"manager": [False], "manager2": [False], "worker": [False]})               # chết thật cả ba
    assert [r["alive"] for r in await topology.probe_members(targets)] == [False, False, False]
