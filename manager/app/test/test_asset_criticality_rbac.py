"""Feature A — RBAC (Admin được sửa, Analyst chỉ xem, kiểm quyền ở API) + audit log."""
import pytest
from sqlalchemy import select

from app.models.config_audit_log import ConfigAuditLog
from test_jwt_auth_and_sessions import jwt_lab, _login, _bearer  # noqa: F401
from test_network_module import AGENT

pytestmark = pytest.mark.asyncio


async def _admin_token(client):
    return _login(client, "soc-admin", "AdminPassword!123").json()["access_token"]


async def _analyst_token(client):
    return _login(client, "soc-analyst", "AnalystPass!123").json()["access_token"]


async def test_admin_can_update_group_criticality_and_audit_log_is_written(jwt_lab):
    client, factory = jwt_lab
    admin = await _admin_token(client)

    created = client.post(
        "/api/v1/groups", json={"name": "Máy chủ", "description": "Server"}, headers=_bearer(admin)
    )
    assert created.status_code == 201, created.text
    group_id = created.json()["id"]
    assert created.json()["criticality"] == "normal"

    resp = client.patch(
        f"/api/v1/groups/{group_id}", json={"criticality": "critical"}, headers=_bearer(admin)
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["criticality"] == "critical"

    async with factory() as db:
        rows = (await db.execute(
            select(ConfigAuditLog).where(ConfigAuditLog.action == "agent_group.criticality_update")
        )).scalars().all()
    assert len(rows) == 1
    assert rows[0].target == group_id
    assert rows[0].detail["old"] == "normal"
    assert rows[0].detail["new"] == "critical"
    assert rows[0].actor == "soc-admin"


async def test_analyst_cannot_update_group_criticality(jwt_lab):
    client, factory = jwt_lab
    admin = await _admin_token(client)
    analyst = await _analyst_token(client)

    created = client.post(
        "/api/v1/groups", json={"name": "HR"}, headers=_bearer(admin)
    )
    group_id = created.json()["id"]

    resp = client.patch(
        f"/api/v1/groups/{group_id}", json={"criticality": "high"}, headers=_bearer(analyst)
    )
    assert resp.status_code == 403


async def test_invalid_criticality_enum_returns_422_with_vietnamese_message(jwt_lab):
    client, factory = jwt_lab
    admin = await _admin_token(client)

    created = client.post("/api/v1/groups", json={"name": "Finance"}, headers=_bearer(admin))
    group_id = created.json()["id"]

    resp = client.patch(
        f"/api/v1/groups/{group_id}", json={"criticality": "siêu-cao"}, headers=_bearer(admin)
    )
    assert resp.status_code == 422
    assert "Mức quan trọng không hợp lệ" in resp.text


async def test_admin_can_set_agent_criticality_override_and_audit_log_is_written(jwt_lab):
    client, factory = jwt_lab
    admin = await _admin_token(client)

    resp = client.patch(
        f"/api/v1/agents/{AGENT}/criticality", json={"override": "critical"}, headers=_bearer(admin)
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["criticality_override"] == "critical"
    assert resp.json()["effective_criticality"] == "critical"
    assert resp.json()["criticality_source"] == "máy"

    async with factory() as db:
        rows = (await db.execute(
            select(ConfigAuditLog).where(ConfigAuditLog.action == "agent.criticality_override_update")
        )).scalars().all()
    assert len(rows) == 1
    assert rows[0].target == AGENT
    assert rows[0].detail["new"] == "critical"


async def test_analyst_cannot_set_agent_criticality_override(jwt_lab):
    client, factory = jwt_lab
    analyst = await _analyst_token(client)

    resp = client.patch(
        f"/api/v1/agents/{AGENT}/criticality", json={"override": "low"}, headers=_bearer(analyst)
    )
    assert resp.status_code == 403


async def test_agent_get_exposes_effective_criticality_to_everyone(jwt_lab):
    client, factory = jwt_lab
    analyst = await _analyst_token(client)

    resp = client.get(f"/api/v1/agents/{AGENT}", headers=_bearer(analyst))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert "effective_criticality" in body
    assert "criticality_source" in body
