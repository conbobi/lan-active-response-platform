"""suggestions() must also propose the inode-verified OUTBOUND peer of a reverse-shell / network-shell incident
(top-level ``network`` dict), not only web-compromise ``chain`` peers. Offline sqlite; no network; block_ip
execution code is never touched -- only the candidate list suggestions() returns."""
from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool

from app.models.base import Base
from app.models.agent import Agent
from app.models.incident import Incident
from app.schemas.enums import IncidentSeverity, IncidentStatus
from app.services.response import access_control as ac

RS_NET = {"network": {"direction": "outbound", "attribution": "inode_verified",
                      "dst_ip": "172.16.212.3", "dst_port": 4444, "pid": 4151,
                      "process_name": "perl", "socket_id": "sock1"}}


@pytest.fixture
async def sf():
    engine = create_async_engine("sqlite+aiosqlite://", connect_args={"check_same_thread": False},
                                 poolclass=StaticPool)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()


async def _seed(sf, evidence, *, agent_ip="172.16.212.4"):
    async with sf() as s:
        s.add(Agent(id="victim", hostname="victim", ip_address=agent_ip, mac_address="00:11:22:33:44:55"))
        s.add(Incident(id="inc1", title="t", description="d", severity=IncidentSeverity.HIGH,
                       status=IncidentStatus.OPEN, agent_id="victim", risk_score=74.0,
                       detection_evidence=evidence, created_at=datetime.now(timezone.utc)))
        await s.commit()


async def _suggest(sf):
    async with sf() as s:
        return await ac.suggestions(s, await s.get(Incident, "inc1"))


async def test_reverse_shell_outbound_peer_is_proposed(sf):
    await _seed(sf, RS_NET)
    ips = {i["ip"]: i for i in await _suggest(sf)}
    assert "172.16.212.3" in ips
    assert ips["172.16.212.3"]["allowed"] is True
    assert "reverse shell" in " ".join(ips["172.16.212.3"]["basis"])


async def test_web_chain_peer_still_proposed_no_regression(sf):
    await _seed(sf, {"chain": {"network": [{"dst": "172.16.212.3:4444", "pid": 7385, "flow_id": "f1"}]}})
    assert "172.16.212.3" in {i["ip"] for i in await _suggest(sf)}


async def test_inbound_socket_not_proposed(sf):
    await _seed(sf, {"network": {"direction": "inbound", "attribution": "inode_verified", "dst_ip": "172.16.212.9"}})
    assert await _suggest(sf) == []


async def test_unverified_socket_not_proposed(sf):
    await _seed(sf, {"network": {"direction": "outbound", "attribution": "heuristic", "dst_ip": "172.16.212.9"}})
    assert await _suggest(sf) == []