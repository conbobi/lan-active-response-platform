"""Full Auto tự chặn IP nguồn (auto_containment.auto_block_source).

Dùng sqlite riêng trong tmp_path — không bao giờ đụng tới larpdb thật.
"""
from datetime import datetime, timezone

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models.base import Base
from app.models.agent import Agent
from app.models.incident import Incident
from app.models.ip_block import IpBlock
from app.models.response_policy import ResponsePolicy
from app.models.system_setting import SystemSetting
from app.services.response import access_control as ac
from app.services.response.auto_containment import auto_block_source

AGENT = "agent-auto-block"
ATTACKER = "100.67.222.3"       # public IP → được phép chặn
GATEWAY = "192.168.0.1"         # nằm trong dải bảo vệ ở test → phải bỏ qua


def _brute_force_incident(inc_id="inc_bf", source_ip=ATTACKER, score=75.0):
    return Incident(
        id=inc_id, title="Authentication brute force", risk_score=score, agent_id=AGENT,
        detection_evidence={"behavior": {
            "agent_id": AGENT, "classification": "authentication_brute_force",
            "source_ip": source_ip, "evidence_id": "auth_grp_1", "source_event_ids": ["auth_1"]}},
    )


def _block_policy(active=True, min_score=50.0, max_score=100.0):
    return ResponsePolicy(
        id="pol_block_bf", name="Chặn tự động IP dò mật khẩu", description="test",
        min_score=min_score, max_score=max_score, action_type="block_ip", scope="agent",
        action_params={"auto": True}, auto_rollback_seconds=1800, priority=100, is_active=active,
    )


@pytest.fixture
async def db(tmp_path, monkeypatch):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'autoblock.db'}")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory.begin() as s:
        s.add(Agent(id=AGENT, hostname=AGENT, ip_address="192.0.2.55", mac_address="00:00:00:00:00:aa"))
    # Agent coi như online; không gửi command thật qua websocket.
    monkeypatch.setattr(ac, "online", lambda agent_id: True)

    async def _noop(*a, **k):
        return None
    monkeypatch.setattr(ac.command_dispatcher, "push_command", _noop)
    # dải bảo vệ để kiểm tra bỏ qua gateway
    monkeypatch.setenv("LARP_PROTECTED_CIDRS", "192.168.0.0/16")
    async with factory() as session:
        yield session


async def _set_full_auto(session, enabled):
    session.add(SystemSetting(key="auto_response_enabled", value={"data": enabled}))
    await session.flush()


async def test_full_auto_blocks_attacker_ip(db):
    await _set_full_auto(db, True)
    db.add(_block_policy())
    incident = _brute_force_incident()
    db.add(incident)
    await db.flush()

    result = await auto_block_source(db, incident, 75.0)

    assert [r["ip"] for r in result] == [ATTACKER]
    assert result[0]["status"] == "DISPATCHED"
    block = (await db.scalars(select(IpBlock).where(IpBlock.target_ip == ATTACKER))).first()
    assert block is not None
    assert block.requested_by == "policy_engine"
    assert block.status == "DISPATCHED"
    assert block.incident_id == incident.id
    assert block.expires_at is not None           # TTL auto-rollback được đặt
    assert block.evidence["auto"] is True


async def test_full_auto_off_does_nothing(db):
    await _set_full_auto(db, False)
    db.add(_block_policy())
    incident = _brute_force_incident()
    db.add(incident)
    await db.flush()

    result = await auto_block_source(db, incident, 75.0)

    assert result == []
    assert (await db.scalars(select(IpBlock))).first() is None


async def test_no_active_policy_means_no_block(db):
    await _set_full_auto(db, True)
    db.add(_block_policy(active=False))           # policy tắt
    incident = _brute_force_incident()
    db.add(incident)
    await db.flush()

    assert await auto_block_source(db, incident, 75.0) == []
    assert (await db.scalars(select(IpBlock))).first() is None


async def test_protected_gateway_ip_is_never_blocked(db):
    await _set_full_auto(db, True)
    db.add(_block_policy())
    incident = _brute_force_incident(inc_id="inc_gw", source_ip=GATEWAY)
    db.add(incident)
    await db.flush()

    result = await auto_block_source(db, incident, 75.0)

    assert result and result[0]["status"] == "skipped_protected"
    assert (await db.scalars(select(IpBlock))).first() is None


async def test_non_source_attack_is_ignored(db):
    await _set_full_auto(db, True)
    db.add(_block_policy())
    incident = Incident(id="inc_fim", title="File change", risk_score=75, agent_id=AGENT,
                        detection_evidence={"behavior": {"classification": "file_integrity_change"}})
    db.add(incident)
    await db.flush()

    assert await auto_block_source(db, incident, 75.0) == []
    assert (await db.scalars(select(IpBlock))).first() is None


async def test_agent_offline_leaves_block_pending(db, monkeypatch):
    await _set_full_auto(db, True)
    monkeypatch.setattr(ac, "online", lambda agent_id: False)
    db.add(_block_policy())
    incident = _brute_force_incident(inc_id="inc_off")
    db.add(incident)
    await db.flush()

    result = await auto_block_source(db, incident, 75.0)

    assert result and result[0]["status"] == "pending_agent_offline"
    block = (await db.scalars(select(IpBlock).where(IpBlock.target_ip == ATTACKER))).first()
    assert block is not None and block.status == "PENDING_APPROVAL"
