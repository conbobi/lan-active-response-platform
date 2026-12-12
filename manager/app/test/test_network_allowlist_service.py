from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.models.network_allowlist import NetworkAllowlistEntry
from app.services.common.network_allowlist_service import NetworkAllowlistService

pytestmark = pytest.mark.asyncio


def _entry(**overrides):
    defaults = dict(
        id="alw_1", cidr="10.10.10.50/32", rule_ids=["network_service_scanning"],
        scope_type="all", scope_id=None, reason="Máy Nessus phòng IT", expires_at=None,
        enabled=True, created_by="admin", hit_count=0, last_hit_at=None,
    )
    defaults.update(overrides)
    return NetworkAllowlistEntry(**defaults)


@pytest.fixture(autouse=True)
def _reset_cache():
    NetworkAllowlistService.invalidate_cache()
    yield
    NetworkAllowlistService.invalidate_cache()


async def test_match_hits_entry_in_cidr_with_matching_rule(mock_db):
    service = NetworkAllowlistService(mock_db)
    service.repository.list_enabled_unexpired = AsyncMock(return_value=[_entry()])

    result = await service.match(agent_id="agent-1", rule_id="network_service_scanning", src_ip="10.10.10.50")
    assert result is not None
    assert result.id == "alw_1"


async def test_match_none_when_rule_not_listed(mock_db):
    service = NetworkAllowlistService(mock_db)
    service.repository.list_enabled_unexpired = AsyncMock(return_value=[_entry(rule_ids=["brute_force"])])

    result = await service.match(agent_id="agent-1", rule_id="network_service_scanning", src_ip="10.10.10.50")
    assert result is None


async def test_match_none_when_ip_outside_cidr(mock_db):
    service = NetworkAllowlistService(mock_db)
    service.repository.list_enabled_unexpired = AsyncMock(return_value=[_entry(cidr="10.10.20.0/24")])

    result = await service.match(agent_id="agent-1", rule_id="network_service_scanning", src_ip="10.10.10.50")
    assert result is None


async def test_match_none_when_expired(mock_db):
    service = NetworkAllowlistService(mock_db)
    expired = _entry(expires_at=datetime.now(timezone.utc) - timedelta(days=1))
    service.repository.list_enabled_unexpired = AsyncMock(return_value=[expired])

    result = await service.match(agent_id="agent-1", rule_id="network_service_scanning", src_ip="10.10.10.50")
    assert result is None


async def test_match_group_scope_requires_membership(mock_db):
    service = NetworkAllowlistService(mock_db)
    service.repository.list_enabled_unexpired = AsyncMock(
        return_value=[_entry(scope_type="group", scope_id="grp_lab")]
    )
    not_member = MagicMock()
    not_member.first.return_value = None
    mock_db.execute = AsyncMock(return_value=not_member)

    result = await service.match(agent_id="agent-outside-lab", rule_id="network_service_scanning", src_ip="10.10.10.50")
    assert result is None

    is_member = MagicMock()
    is_member.first.return_value = ("agent-in-lab",)
    mock_db.execute = AsyncMock(return_value=is_member)
    result = await service.match(agent_id="agent-in-lab", rule_id="network_service_scanning", src_ip="10.10.10.50")
    assert result is not None


async def test_match_agent_scope_only_matches_named_agent(mock_db):
    service = NetworkAllowlistService(mock_db)
    service.repository.list_enabled_unexpired = AsyncMock(
        return_value=[_entry(scope_type="agent", scope_id="metasploitable3-ub1404")]
    )

    other = await service.match(agent_id="other-agent", rule_id="network_service_scanning", src_ip="10.10.10.50")
    assert other is None

    same = await service.match(agent_id="metasploitable3-ub1404", rule_id="network_service_scanning", src_ip="10.10.10.50")
    assert same is not None


async def test_match_disabled_entry_never_matches(mock_db):
    service = NetworkAllowlistService(mock_db)
    service.repository.list_enabled_unexpired = AsyncMock(return_value=[_entry(enabled=False)])

    result = await service.match(agent_id="agent-1", rule_id="network_service_scanning", src_ip="10.10.10.50")
    assert result is None


async def test_record_hit_increments_counter_and_inserts_row(mock_db):
    service = NetworkAllowlistService(mock_db)
    entry = _entry(hit_count=3)
    service.repository.get = AsyncMock(return_value=entry)
    service.repository.add_hit = AsyncMock()

    await service.record_hit("alw_1", agent_id="agent-1", rule_id="network_service_scanning",
                              src_ip="10.10.10.50", would_be_score=65.0)

    assert entry.hit_count == 4
    assert entry.last_hit_at is not None
    service.repository.add_hit.assert_awaited_once()


async def test_expire_due_disables_and_audits(mock_db):
    service = NetworkAllowlistService(mock_db)
    overdue = _entry(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
    service.repository.list_due_for_expiry = AsyncMock(return_value=[overdue])

    count = await service.expire_due(actor="system")

    assert count == 1
    assert overdue.enabled is False
    mock_db.add.assert_called()  # ConfigAuditLog write


async def test_is_known_threat_ip_true_when_local_indicator_confident(mock_db):
    service = NetworkAllowlistService(mock_db)
    indicator = MagicMock(confidence=80.0)
    with_patch = AsyncMock(return_value=indicator)
    service.session = mock_db

    from app.repositories import threat_indicator_repository
    original = threat_indicator_repository.ThreatIndicatorRepository.lookup
    threat_indicator_repository.ThreatIndicatorRepository.lookup = with_patch
    try:
        result = await service.is_known_threat_ip("1.2.3.4")
    finally:
        threat_indicator_repository.ThreatIndicatorRepository.lookup = original
    assert result is True


async def test_cache_is_not_requeried_within_ttl(mock_db):
    service = NetworkAllowlistService(mock_db)
    service.repository.list_enabled_unexpired = AsyncMock(return_value=[_entry()])

    await service.match(agent_id="a", rule_id="network_service_scanning", src_ip="10.10.10.50")
    await service.match(agent_id="a", rule_id="network_service_scanning", src_ip="10.10.10.50")

    assert service.repository.list_enabled_unexpired.await_count == 1
