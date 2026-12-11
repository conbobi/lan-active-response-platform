from unittest.mock import AsyncMock, MagicMock

import pytest

from app.services.detection.risk_assessment_service import RiskAssessmentService

pytestmark = pytest.mark.asyncio


def _service(mock_db):
    service = RiskAssessmentService(mock_db)
    service.network_allowlist_service = MagicMock()
    service.network_allowlist_service.is_known_threat_ip = AsyncMock(return_value=False)
    service.network_allowlist_service.match = AsyncMock(return_value=None)
    service.network_allowlist_service.record_hit = AsyncMock()
    return service


async def test_rule_without_behavior_findings_passes_through_unchanged(mock_db):
    service = _service(mock_db)
    context = {}
    score, reason = await service._apply_network_allowlist("agent-1", "network_service_scanning", 65.0, "scan", context)
    assert (score, reason) == (65.0, "scan")
    service.network_allowlist_service.match.assert_not_awaited()


async def test_finding_without_source_ip_is_kept(mock_db):
    service = _service(mock_db)
    context = {"behavior_findings": {"network_service_scanning": [(65.0, {"source_ip": None})]}}
    score, reason = await service._apply_network_allowlist("agent-1", "network_service_scanning", 65.0, "scan", context)
    assert score == 65.0
    service.network_allowlist_service.match.assert_not_awaited()


async def test_allowlisted_single_finding_drops_score_to_zero_and_records_hit(mock_db):
    service = _service(mock_db)
    entry = MagicMock(id="alw_1")
    service.network_allowlist_service.match = AsyncMock(return_value=entry)
    context = {"behavior_findings": {
        "network_service_scanning": [(65.0, {"source_ip": "10.10.10.50", "evidence_id": "e1"})]
    }}

    score, reason = await service._apply_network_allowlist(
        "agent-1", "network_service_scanning", 65.0, "Observed inbound TCP traffic", context
    )

    assert score == 0.0
    assert reason == ""
    assert context["behavior_findings"]["network_service_scanning"] == []
    service.network_allowlist_service.record_hit.assert_awaited_once_with(
        "alw_1", agent_id="agent-1", rule_id="network_service_scanning", src_ip="10.10.10.50", would_be_score=65.0,
    )


async def test_known_ioc_source_is_never_allowlisted(mock_db):
    service = _service(mock_db)
    service.network_allowlist_service.is_known_threat_ip = AsyncMock(return_value=True)
    context = {"behavior_findings": {
        "network_service_scanning": [(65.0, {"source_ip": "1.2.3.4"})]
    }}

    score, reason = await service._apply_network_allowlist("agent-1", "network_service_scanning", 65.0, "scan", context)

    assert score == 65.0
    service.network_allowlist_service.match.assert_not_awaited()


async def test_mixed_sources_rescale_score_to_remaining_max(mock_db):
    service = _service(mock_db)
    allowed_entry = MagicMock(id="alw_1")

    async def fake_match(*, agent_id, rule_id, src_ip):
        return allowed_entry if src_ip == "10.10.10.50" else None

    service.network_allowlist_service.match = AsyncMock(side_effect=fake_match)
    # best finding (85.0) comes from the allowlisted IP; second finding (75.0) from a non-allowlisted IP.
    context = {"behavior_findings": {"brute_force": [
        (85.0, {"source_ip": "10.10.10.50"}),
        (75.0, {"source_ip": "203.0.113.9"}),
    ]}}

    # brute_force_rule.evaluate() returns `score * base_score/30`; simulate base_score=75 => scale 2.5.
    score, reason = await service._apply_network_allowlist(
        "agent-1", "brute_force", 85.0 * 75.0 / 30.0, "password_burst from 10.10.10.50", context
    )

    assert score == pytest.approx(75.0 * 75.0 / 30.0, rel=1e-6)
    assert "đã bỏ qua 1 nguồn" in reason
    assert context["behavior_findings"]["brute_force"] == [(75.0, {"source_ip": "203.0.113.9"})]


async def test_different_rule_from_same_ip_is_not_affected(mock_db):
    """Allowlisting network_service_scanning for an IP must not suppress brute_force from that IP."""
    service = _service(mock_db)

    async def fake_match(*, agent_id, rule_id, src_ip):
        return MagicMock(id="alw_1") if rule_id == "network_service_scanning" else None

    service.network_allowlist_service.match = AsyncMock(side_effect=fake_match)
    context = {"behavior_findings": {"brute_force": [(75.0, {"source_ip": "10.10.10.50"})]}}

    score, reason = await service._apply_network_allowlist("agent-1", "brute_force", 187.5, "brute force", context)

    assert score == 187.5
    assert context["behavior_findings"]["brute_force"] == [(75.0, {"source_ip": "10.10.10.50"})]


async def test_repeated_source_ip_only_evaluated_once(mock_db):
    service = _service(mock_db)
    context = {"behavior_findings": {"web_attack": [
        (75.0, {"source_ip": "10.10.10.50"}),
        (60.0, {"source_ip": "10.10.10.50"}),
    ]}}

    await service._apply_network_allowlist("agent-1", "web_attack", 75.0, "sqli", context)

    assert service.network_allowlist_service.match.await_count == 1
    assert service.network_allowlist_service.is_known_threat_ip.await_count == 1
