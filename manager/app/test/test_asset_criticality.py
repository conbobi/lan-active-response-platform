"""Feature A — Mức quan trọng của máy (asset criticality).

Kiểm tra:
  1. get_effective_criticality(): mặc định "normal", nhóm thắng cao nhất, override thắng nhóm, cache.
  2. RiskAssessmentService.process_risk(): không cấu hình gì -> hành vi/điểm số giữ nguyên như trước
     khi có Feature A; multiplier > 1 luôn áp dụng; multiplier < 1 KHÔNG được hạ điểm khi có IOC/
     raw >= 85/đã đủ điều kiện bypass EMA; giới hạn 100 điểm.
  3. PolicyEngineService: máy "critical" bị chờ duyệt (không auto) cho isolate/kill_process_tree
     dù graduated response coi mức đó là auto.
"""
import uuid
import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker

from app.models.base import Base
from app.models.agent import Agent
from app.models.agent_group import AgentGroup, AgentGroupMember
from app.models.config_audit_log import ConfigAuditLog
from app.services.common import asset_criticality
from app.services.common.asset_criticality import get_effective_criticality, invalidate

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    invalidate()
    async with factory() as session:
        yield session
    invalidate()
    await engine.dispose()


def _agent(agent_id="agent-1", override=None):
    return Agent(
        id=agent_id, hostname=agent_id, ip_address="10.0.0.1", mac_address=f"00:00:00:00:00:{uuid.uuid4().hex[:2]}",
        criticality_override=override,
    )


# ---------------------------------------------------------------------------
# 1. get_effective_criticality()
# ---------------------------------------------------------------------------

async def test_default_criticality_is_normal_when_unconfigured(db_session):
    db_session.add(_agent("agent-1"))
    await db_session.commit()

    level, multiplier, source = await get_effective_criticality(db_session, "agent-1")
    assert level == "normal"
    assert multiplier == 1.0
    assert source == "mặc định"


async def test_unknown_agent_id_falls_back_to_default(db_session):
    level, multiplier, source = await get_effective_criticality(db_session, "does-not-exist")
    assert (level, multiplier) == ("normal", 1.0)


async def test_highest_group_wins_when_agent_in_multiple_groups(db_session):
    agent = _agent("agent-1")
    g_low = AgentGroup(id="grp_low", name="Low Group", criticality="low")
    g_high = AgentGroup(id="grp_high", name="Máy chủ", criticality="high")
    db_session.add_all([agent, g_low, g_high])
    await db_session.flush()
    db_session.add_all([
        AgentGroupMember(group_id="grp_low", agent_id="agent-1"),
        AgentGroupMember(group_id="grp_high", agent_id="agent-1"),
    ])
    await db_session.commit()

    level, multiplier, source = await get_effective_criticality(db_session, "agent-1")
    assert level == "high"
    assert multiplier == 1.25
    assert source == 'nhóm "Máy chủ"'


async def test_agent_override_beats_group_membership(db_session):
    agent = _agent("agent-1", override="low")
    group = AgentGroup(id="grp_crit", name="Server", criticality="critical")
    db_session.add_all([agent, group])
    await db_session.flush()
    db_session.add(AgentGroupMember(group_id="grp_crit", agent_id="agent-1"))
    await db_session.commit()

    level, multiplier, source = await get_effective_criticality(db_session, "agent-1")
    assert level == "low"
    assert multiplier == 0.7
    assert source == "máy"


async def test_cache_is_served_until_invalidated(db_session, monkeypatch):
    db_session.add(_agent("agent-1"))
    await db_session.commit()

    level, _, _ = await get_effective_criticality(db_session, "agent-1")
    assert level == "normal"

    # Change underlying data without invalidating: cached value should still be returned.
    agent = await db_session.get(Agent, "agent-1")
    agent.criticality_override = "critical"
    await db_session.commit()
    level, _, _ = await get_effective_criticality(db_session, "agent-1")
    assert level == "normal"

    invalidate("agent-1")
    level, _, _ = await get_effective_criticality(db_session, "agent-1")
    assert level == "critical"


# ---------------------------------------------------------------------------
# 2. RiskAssessmentService.process_risk() — adjustment math & safety rule
# ---------------------------------------------------------------------------

from app.services.detection.risk_assessment_service import RiskAssessmentService  # noqa: E402


def _service(mock_db, mock_notification_service, criticality_tuple):
    service = RiskAssessmentService(mock_db)
    service.risk_repo = MagicMock()
    service.risk_repo.add = AsyncMock()
    service.risk_repo.get_latest_by_agent = MagicMock(return_value=[])
    service.agent_repo = MagicMock()
    service.agent_repo.get = AsyncMock(return_value=MagicMock(hostname="agent-1", isolate=MagicMock()))
    service.whitelist_service = MagicMock()
    service.whitelist_service.is_whitelisted = AsyncMock(return_value=False)
    service.threat_intel_service = MagicMock()
    service.threat_intel_service.check_hash = AsyncMock(return_value={"is_malicious": False})
    service.threat_intel_service.check_ip = AsyncMock(return_value={"is_malicious": False})
    service.setting_service = MagicMock()
    service.setting_service.get_risk_thresholds = AsyncMock(return_value={
        "log": 30.0, "alert": 30.0, "alert_with_buttons": 60.0, "auto_isolate": 80.0,
        "incident_creation_threshold": 50.0,
    })
    service.notification_service = mock_notification_service
    return service


async def _run_process_risk(mock_db, mock_notification_service, raw_score, criticality_tuple, process_list=None):
    service = _service(mock_db, mock_notification_service, criticality_tuple)
    with patch(
        "app.services.detection.risk_assessment_service.RiskAssessmentService.evaluate",
        new_callable=AsyncMock,
    ) as mock_evaluate, patch(
        "app.services.detection.risk_assessment_service.get_effective_criticality",
        new_callable=AsyncMock,
        return_value=criticality_tuple,
    ), patch(
        "app.services.response.policy_engine_service.PolicyEngineService.evaluate_and_execute",
        new_callable=AsyncMock,
    ), patch(
        "app.services.detection.risk_assessment_service.IncidentService",
    ) as MockIncService:
        mock_inc_instance = MagicMock()
        mock_inc_instance.create_from_risk = AsyncMock(return_value=MagicMock(id="inc-123"))
        MockIncService.return_value = mock_inc_instance

        factors = {"total_score": raw_score}
        mock_evaluate.return_value = (raw_score, factors)

        from app.schemas.risk import RiskAssessmentDTO
        dto = RiskAssessmentDTO(
            agent_id="agent-1", cpu_usage=10.0, process_list=process_list or [], network_connections=[],
        )
        record = await service.process_risk(dto.agent_id, dto)
        return record


async def test_unconfigured_criticality_leaves_score_unchanged(mock_db, mock_notification_service):
    """Không cấu hình gì (multiplier 1.0): điểm rủi ro phải giống hệt trước khi có Feature A."""
    record = await _run_process_risk(mock_db, mock_notification_service, 42.0, ("normal", 1.0, "mặc định"))
    assert record.score == 42.0
    assert record.factors["criticality"]["adjusted_score"] == 42.0
    assert record.factors["criticality"]["effective_multiplier"] == 1.0


async def test_critical_multiplier_always_boosts_score(mock_db, mock_notification_service):
    record = await _run_process_risk(mock_db, mock_notification_service, 40.0, ("critical", 1.5, "máy"))
    assert record.factors["criticality"]["adjusted_score"] == 60.0
    assert record.factors["criticality"]["effective_multiplier"] == 1.5


async def test_adjusted_score_is_capped_at_100(mock_db, mock_notification_service):
    record = await _run_process_risk(mock_db, mock_notification_service, 90.0, ("critical", 1.5, "máy"))
    assert record.factors["criticality"]["adjusted_score"] == 100.0


async def test_low_multiplier_discount_applies_when_safe(mock_db, mock_notification_service):
    """Raw score thấp, không IOC: hệ số < 1 (máy 'low') được áp dụng bình thường."""
    record = await _run_process_risk(mock_db, mock_notification_service, 40.0, ("low", 0.7, 'nhóm "Văn phòng"'))
    assert record.factors["criticality"]["adjusted_score"] == 28.0
    assert record.factors["criticality"]["effective_multiplier"] == 0.7


async def test_low_multiplier_never_discounts_high_raw_score(mock_db, mock_notification_service):
    """An toàn: raw_score >= 85 -> hệ số giảm KHÔNG được áp dụng (effective_multiplier ép về 1.0)."""
    record = await _run_process_risk(mock_db, mock_notification_service, 90.0, ("low", 0.7, "máy"))
    assert record.factors["criticality"]["effective_multiplier"] == 1.0
    assert record.factors["criticality"]["adjusted_score"] == 90.0


async def test_low_multiplier_never_discounts_ioc_signal(mock_db, mock_notification_service):
    """An toàn: có IOC (threat-intel hit) -> hệ số giảm KHÔNG được áp dụng dù raw_score thấp."""
    from app.services.detection.risk_assessment_service import IOC_RULES
    ioc_rule = next(iter(IOC_RULES))
    record = await _run_process_risk(
        mock_db, mock_notification_service, 40.0, ("low", 0.7, "máy"),
    )
    # Re-run with an IOC rule present in factors to force unsafe_to_discount=True.
    service = _service(mock_db, mock_notification_service, ("low", 0.7, "máy"))
    with patch(
        "app.services.detection.risk_assessment_service.RiskAssessmentService.evaluate",
        new_callable=AsyncMock,
    ) as mock_evaluate, patch(
        "app.services.detection.risk_assessment_service.get_effective_criticality",
        new_callable=AsyncMock, return_value=("low", 0.7, "máy"),
    ), patch(
        "app.services.response.policy_engine_service.PolicyEngineService.evaluate_and_execute",
        new_callable=AsyncMock,
    ), patch(
        "app.services.detection.risk_assessment_service.IncidentService",
    ) as MockIncService:
        mock_inc_instance = MagicMock()
        mock_inc_instance.create_from_risk = AsyncMock(return_value=MagicMock(id="inc-123"))
        MockIncService.return_value = mock_inc_instance
        mock_evaluate.return_value = (40.0, {"total_score": 40.0, ioc_rule: True})

        from app.schemas.risk import RiskAssessmentDTO
        dto = RiskAssessmentDTO(agent_id="agent-1", cpu_usage=10.0, process_list=[], network_connections=[])
        record = await service.process_risk(dto.agent_id, dto)

    assert record.factors["criticality"]["effective_multiplier"] == 1.0
    assert record.factors["criticality"]["adjusted_score"] == 40.0


# ---------------------------------------------------------------------------
# 3. PolicyEngineService — critical asset gating for isolate/kill_process_tree
# ---------------------------------------------------------------------------

from app.services.response.policy_engine_service import PolicyEngineService  # noqa: E402


async def test_critical_asset_isolate_requires_approval(db_session):
    agent = _agent("agent-1", override="critical")
    db_session.add(agent)
    await db_session.commit()

    service = PolicyEngineService(db_session)
    service.policy_service.match_policy = AsyncMock(return_value=None)
    service.group_service.list_groups_for_agent = AsyncMock(return_value=[])

    result = await service.evaluate_and_execute("agent-1", risk_score=92.0, dry_run=True)

    assert result.action_type == "isolate"
    assert result.executed is False
    assert result.execution_summary["auto"] is False
    assert result.execution_summary["gating_reason"] == "Chờ duyệt vì máy Rất quan trọng"


async def test_normal_asset_isolate_stays_automatic(db_session):
    agent = _agent("agent-1")  # normal, no override, no group
    db_session.add(agent)
    await db_session.commit()

    service = PolicyEngineService(db_session)
    service.policy_service.match_policy = AsyncMock(return_value=None)
    service.group_service.list_groups_for_agent = AsyncMock(return_value=[])
    service._execute = AsyncMock(return_value=MagicMock(execution_summary={"auto": True}))

    await service.evaluate_and_execute("agent-1", risk_score=92.0, dry_run=True)

    service._execute.assert_awaited_once()
    call_args = service._execute.call_args
    assert call_args.args[1] == "isolate"


async def test_critical_asset_ip_block_stays_automatic(db_session):
    """IP blocking không thuộc CRITICAL_ASSET_GATED_ACTIONS nên vẫn tự động với máy critical."""
    from app.services.response import policy_engine_service as pes_module
    assert "block_ip" not in pes_module.CRITICAL_ASSET_GATED_ACTIONS
