"""14/12: the request that ran the backdoor was the chain's command_injection stage (inc_4defa896a6f2, 85), and the
same request also opened "Automated http activity" (inc_8b3b8fba5a80, 55) on its own ten seconds later."""
from datetime import datetime, timezone
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models.agent import Agent
from app.models.base import Base
from app.models.incident import Incident, IncidentStatus
from app.services.incident.incident_service import IncidentService

AGENT, ATTACKER = "metasploitable3-ub1404", "192.168.0.128"
REQUEST = "wlog_03079183d79bb1ea65262babca8e4c1803326907"


@pytest.fixture
async def factory(monkeypatch):
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    maker = async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    async with maker.begin() as db:
        db.add(Agent(id=AGENT, hostname="victim", ip_address="192.168.0.135", mac_address="00:0c:29:13:2f:c0"))
        db.add(Incident(id="inc_chain", title="Web Application Compromise", severity="CRITICAL", status=IncidentStatus.OPEN,
                        agent_id=AGENT, risk_score=85, fingerprint="chain", detection_evidence={
                            "rule_id": "web_compromise_chain", "factors": [
                                {"rule": "command_injection", "score": 20, "evidence_ids": [REQUEST]},
                                {"rule": "web_spawned_shell", "score": 25, "evidence_ids": ["proc_06b7"]}]}))
    yield maker
    await engine.dispose()


def http(*ids, classification="automated_http_activity"):
    return {"evidence_id": "http_group_1", "evidence_type": "http", "classification": classification,
            "source": "web_access_logs", "agent_id": AGENT, "source_ip": ATTACKER, "service": "flask_web",
            "request_path": "/ping", "source_event_ids": list(ids)}


async def detect(maker, behavior, monkeypatch):
    async with maker.begin() as db:
        service = IncidentService(db)
        monkeypatch.setattr(service.notification_service, "send_alert", AsyncMock())
        db.info["defer_incident_events"] = True
        incident = await service.create_from_risk(AGENT, 55.0, {"web_attack": "automated_http_activity (curl)"},
                                                  behavior=behavior)
        return incident.id


@pytest.mark.asyncio
async def test_request_already_in_the_chain_is_recorded_on_the_chain(factory, monkeypatch):
    assert await detect(factory, http(REQUEST), monkeypatch) == "inc_chain"
    assert await detect(factory, http(REQUEST), monkeypatch) == "inc_chain"   # a repeat adds no second note
    async with factory() as db:
        incidents = (await db.scalars(select(Incident))).all()
        chain = await db.get(Incident, "inc_chain")
        notes = await IncidentService(db).list_notes("inc_chain")
    assert len(incidents) == 1
    assert chain.detection_evidence["linked_detections"] == ["http_group_1"]
    assert chain.risk_score == 85
    assert sum("automated_http_activity" in n.content for n in notes) == 1


@pytest.mark.asyncio
async def test_a_request_outside_the_chain_still_opens_its_own_incident(factory, monkeypatch):
    other = "wlog_ffffffffffffffffffffffffffffffffffffffff"
    assert await detect(factory, http(REQUEST, other), monkeypatch) != "inc_chain"
    async with factory() as db:
        assert len((await db.scalars(select(Incident))).all()) == 2


@pytest.mark.asyncio
async def test_closed_or_false_positive_chain_does_not_absorb(factory, monkeypatch):
    async with factory.begin() as db:
        (await db.get(Incident, "inc_chain")).label = "false_positive"
    assert await detect(factory, http(REQUEST), monkeypatch) != "inc_chain"
