"""Feature B (network allowlist): only Admin can write; Analyst/Operator can only read/test."""
import pytest

from test_jwt_auth_and_sessions import jwt_lab, _login, _bearer  # noqa: F401  (fixture + helpers reuse)

BASE = "/api/v1/allowlist/network"


def _create_payload(**overrides):
    payload = {
        "cidr": "10.10.10.50",
        "rule_ids": ["network_service_scanning"],
        "scope_type": "all",
        "reason": "Máy Nessus của phòng IT quét mỗi tối thứ Sáu",
    }
    payload.update(overrides)
    return payload


@pytest.mark.asyncio
async def test_admin_can_create_analyst_cannot(jwt_lab):
    client, _factory = jwt_lab
    admin = _bearer(_login(client, "soc-admin", "AdminPassword!123").json()["access_token"])
    analyst = _bearer(_login(client, "soc-analyst", "AnalystPass!123").json()["access_token"])

    denied = client.post(BASE + "/", headers=analyst, json=_create_payload())
    assert denied.status_code == 403, denied.text

    created = client.post(BASE + "/", headers=admin, json=_create_payload())
    assert created.status_code == 201, created.text
    entry_id = created.json()["id"]

    # Analyst can read the list and the created entry's hits.
    listed = client.get(BASE + "/", headers=analyst)
    assert listed.status_code == 200
    assert any(e["id"] == entry_id for e in listed.json())

    hits = client.get(f"{BASE}/{entry_id}/hits", headers=analyst)
    assert hits.status_code == 200

    # Analyst cannot update or delete.
    assert client.patch(f"{BASE}/{entry_id}", headers=analyst, json={"enabled": False}).status_code == 403
    assert client.delete(f"{BASE}/{entry_id}", headers=analyst).status_code == 403

    # Admin can update and delete.
    updated = client.patch(f"{BASE}/{entry_id}", headers=admin, json={"enabled": False})
    assert updated.status_code == 200
    assert updated.json()["enabled"] is False
    assert client.delete(f"{BASE}/{entry_id}", headers=admin).status_code == 204


@pytest.mark.asyncio
async def test_analyst_can_call_dry_run_test_endpoint(jwt_lab):
    client, _factory = jwt_lab
    analyst = _bearer(_login(client, "soc-analyst", "AnalystPass!123").json()["access_token"])

    result = client.post(
        BASE + "/test", headers=analyst,
        json={"agent_id": "agent-1", "rule_id": "network_service_scanning", "src_ip": "10.10.10.50"},
    )
    assert result.status_code == 200, result.text
    assert result.json()["matched"] is False


@pytest.mark.asyncio
async def test_rules_endpoint_lists_eligible_rules(jwt_lab):
    client, _factory = jwt_lab
    analyst = _bearer(_login(client, "soc-analyst", "AnalystPass!123").json()["access_token"])
    result = client.get(BASE + "/rules", headers=analyst)
    assert result.status_code == 200
    rule_ids = {item["rule_id"] for item in result.json()}
    assert rule_ids == {"network_service_scanning", "brute_force", "web_attack"}


@pytest.mark.asyncio
async def test_invalid_cidr_returns_422(jwt_lab):
    client, _factory = jwt_lab
    admin = _bearer(_login(client, "soc-admin", "AdminPassword!123").json()["access_token"])
    assert client.post(BASE + "/", headers=admin, json=_create_payload(cidr="0.0.0.0/0")).status_code == 422
    assert client.post(BASE + "/", headers=admin, json=_create_payload(cidr="10.0.0.0/8")).status_code == 422
    assert client.post(BASE + "/", headers=admin, json=_create_payload(rule_ids=[])).status_code == 422
    assert client.post(BASE + "/", headers=admin, json=_create_payload(reason="short")).status_code == 422
