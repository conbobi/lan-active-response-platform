import uuid

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.exceptions import NotFoundError
from app.models.agent import Agent
from app.models.ai_analysis import AIAnalysis
from app.models.base import Base
from app.models.detection_rule import DetectionRule
from app.models.incident import Incident
from app.models.rule_candidate import RuleCandidate
from app.models.rule_monitor_hit import RuleMonitorHit
from app.services.incident.incident_rule_mapping_service import IncidentRuleMappingService
from test_jwt_auth_and_sessions import jwt_lab, _login, _bearer  # noqa: F401

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        session.add(Agent(id="agent-1", hostname="agent-1", ip_address="10.0.0.1", mac_address="00:00:00:00:00:01"))
        await session.commit()
        yield session
    await engine.dispose()


def _candidate(name, techniques, status="active"):
    return RuleCandidate(id=uuid.uuid4(), rule_yaml="title: x", rule_name=name, status=status, mitre_techniques=techniques)


async def test_fired_ai_rule_links_to_rule_detail(db):
    rule = _candidate("Reverse shell", ["T1059.004"])
    db.add(rule)
    db.add(Incident(id="inc-1", title="t", description="d", agent_id="agent-1",
                    detection_evidence={"rule_id": str(rule.id), "rule_version": "abc"}))
    await db.commit()

    result = await IncidentRuleMappingService(db).related_rules("inc-1")

    assert [r["rule_id"] for r in result["fired"]] == [str(rule.id)]
    assert result["fired"][0]["link"] == f"/ai-dashboard/rules/{rule.id}"
    assert result["fired"][0]["kind"] == "ai_rule"
    assert result["related"] == []


async def test_risk_factors_map_to_core_rules_and_builtin(db):
    db.add(DetectionRule(rule_id="brute_force", name="Brute Force", enabled=True))
    db.add(Incident(id="inc-2", title="t", description="d", agent_id="agent-1", detection_evidence={
        "rule_id": "risk_assessment",
        "factors": [{"rule": "brute_force", "score": 40}, {"rule": "sqli_probe_observed", "score": 20}],
    }))
    await db.commit()

    fired = (await IncidentRuleMappingService(db).related_rules("inc-2"))["fired"]

    by_id = {r["rule_id"]: r for r in fired}
    assert "risk_assessment" not in by_id
    assert by_id["brute_force"]["kind"] == "core_rule"
    assert by_id["brute_force"]["link"] == "/rules/detection?rule=brute_force"
    assert by_id["sqli_probe_observed"]["kind"] == "builtin"
    assert by_id["sqli_probe_observed"]["link"] is None


async def test_related_rules_from_ai_techniques_are_separate_and_ranked(db):
    exact = _candidate("Exact match", ["T1110.001"])
    parent = _candidate("Parent match", ["T1110.003"])
    rejected = _candidate("Rejected", ["T1110.001"], status="rejected")
    unrelated = _candidate("Unrelated", ["T1059"])
    db.add_all([exact, parent, rejected, unrelated])
    db.add(Incident(id="inc-3", title="t", description="d", agent_id="agent-1", detection_evidence={}))
    await db.flush()
    db.add(AIAnalysis(incident_id="inc-3", summary="s",
                      mitre_techniques=[{"id": "T1110.001", "evidence_ids": ["e1"]}, {"id": "T1046", "evidence_ids": ["e2"]}]))
    await db.commit()

    result = await IncidentRuleMappingService(db).related_rules("inc-3")

    assert result["fired"] == []
    assert [r["name"] for r in result["related"]] == ["Exact match", "Parent match"]
    assert result["related"][0]["match"] == "exact"
    assert result["related"][1]["match"] == "parent"
    assert result["uncovered_techniques"] == ["T1046"]


async def test_monitor_rule_hits_on_incident_evidence(db):
    monitor = _candidate("Monitoring rule", ["T1059"], status="validated")
    db.add(monitor)
    db.add(Incident(id="inc-4", title="t", description="d", agent_id="agent-1", detection_evidence={
        "behavior": {"evidence_id": "grp_1", "source_event_ids": ["ev_9"]},
    }))
    await db.flush()
    db.add(RuleMonitorHit(rule_id=monitor.id, agent_id="agent-1", evidence_id="ev_9"))
    db.add(RuleMonitorHit(rule_id=monitor.id, agent_id="other-agent", evidence_id="grp_1"))
    await db.commit()

    fired = (await IncidentRuleMappingService(db).related_rules("inc-4"))["fired"]

    assert len(fired) == 1
    assert fired[0]["kind"] == "monitor_rule"
    assert fired[0]["evidence_ids"] == ["ev_9"]


async def test_unknown_incident_raises_not_found(db):
    with pytest.raises(NotFoundError):
        await IncidentRuleMappingService(db).related_rules("missing")



async def test_related_rules_endpoint_readable_by_analyst(jwt_lab):
    client, _factory = jwt_lab
    token = _login(client, "soc-analyst", "AnalystPass!123").json()["access_token"]

    resp = client.get("/api/v1/incidents/inc_jwt/related-rules", headers=_bearer(token))
    assert resp.status_code == 200, resp.text
    assert set(resp.json()) >= {"fired", "related", "techniques", "uncovered_techniques"}

    missing = client.get("/api/v1/incidents/nope/related-rules", headers=_bearer(token))
    assert missing.status_code == 404
