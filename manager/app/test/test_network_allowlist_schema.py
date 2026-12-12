import pytest
from pydantic import ValidationError

from app.schemas.network_allowlist import NetworkAllowlistEntryCreate


def _base(**overrides):
    payload = dict(
        cidr="10.10.10.50",
        rule_ids=["network_service_scanning"],
        scope_type="all",
        reason="Máy Nessus của phòng IT",
    )
    payload.update(overrides)
    return payload


def test_bare_ip_gets_32_suffix():
    dto = NetworkAllowlistEntryCreate(**_base())
    assert dto.cidr == "10.10.10.50/32"


def test_rejects_zero_zero_zero_zero_slash_zero():
    with pytest.raises(ValidationError):
        NetworkAllowlistEntryCreate(**_base(cidr="0.0.0.0/0"))


def test_rejects_invalid_cidr():
    with pytest.raises(ValidationError):
        NetworkAllowlistEntryCreate(**_base(cidr="not-an-ip"))


def test_rejects_wide_range_without_confirmation():
    with pytest.raises(ValidationError):
        NetworkAllowlistEntryCreate(**_base(cidr="10.0.0.0/8"))


def test_accepts_wide_range_with_confirmation():
    dto = NetworkAllowlistEntryCreate(**_base(cidr="10.0.0.0/8", confirm_wide_range=True))
    assert dto.cidr == "10.0.0.0/8"


def test_rejects_empty_rule_ids():
    with pytest.raises(ValidationError):
        NetworkAllowlistEntryCreate(**_base(rule_ids=[]))


def test_rejects_unknown_rule_id():
    with pytest.raises(ValidationError):
        NetworkAllowlistEntryCreate(**_base(rule_ids=["not_a_real_rule"]))


def test_rejects_short_reason():
    with pytest.raises(ValidationError):
        NetworkAllowlistEntryCreate(**_base(reason="too short"))


def test_scope_group_requires_scope_id():
    with pytest.raises(ValidationError):
        NetworkAllowlistEntryCreate(**_base(scope_type="group"))


def test_scope_all_rejects_scope_id():
    with pytest.raises(ValidationError):
        NetworkAllowlistEntryCreate(**_base(scope_type="all", scope_id="grp_123"))


def test_default_expiry_is_30_days_when_omitted():
    dto = NetworkAllowlistEntryCreate(**_base())
    assert dto.expires_at is not None


def test_permanent_requires_confirmation_flag_to_stay_permanent():
    dto = NetworkAllowlistEntryCreate(**_base(confirm_permanent=True))
    assert dto.expires_at is None


def test_expiry_cannot_exceed_max_days():
    from datetime import datetime, timedelta, timezone
    too_far = datetime.now(timezone.utc) + timedelta(days=200)
    with pytest.raises(ValidationError):
        NetworkAllowlistEntryCreate(**_base(expires_at=too_far))
