"""Luồng quản trị viên duyệt syn_protect từ giao diện sự cố (theo luồng isolate)."""
import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from app.schemas.enums import AgentStatus
from app.models.agent import Agent
from app.core.exceptions import BadRequestError
from app.services.response.response_action_service import ResponseActionService, NO_ROLLBACK_ACTIONS
from app.services.response.snapshot_service import SnapshotService
from app.core.response_safety import CONFIRMATION_REQUIRED


def _service(mock_db):
    mock_agent = Agent(id="agent_1", hostname="victim", ip_address="192.168.0.135", status=AgentStatus.ACTIVE)
    mock_agent.is_isolated = False
    service = ResponseActionService(mock_db)
    service.agent_repo.get = AsyncMock(return_value=mock_agent)
    service.action_repo.get_active_cooldown = AsyncMock(return_value=None)
    service.action_repo.add = AsyncMock()
    service.cmd_repo.add = AsyncMock()
    service.audit_service.record_event = AsyncMock()
    service.setting_service.get_auto_rollback_settings = AsyncMock(
        return_value={"timeout_seconds": 300, "enabled": True, "cooldown_seconds": 600})
    service.snapshot_service.capture_snapshot = AsyncMock(return_value={"action_type": "syn_protect"})
    return service


def test_syn_protect_is_confirmation_required_and_stateful():
    assert "syn_protect" in CONFIRMATION_REQUIRED       # cần phê duyệt (Bán tự động)
    assert "syn_protect" not in NO_ROLLBACK_ACTIONS      # stateful -> có auto-rollback (đã tự gỡ)


@pytest.mark.asyncio
async def test_syn_protect_requires_confirmation(mock_db):
    service = _service(mock_db)
    with patch("app.services.response.response_action_service.command_dispatcher.push_command", AsyncMock()):
        with pytest.raises(BadRequestError):
            await service.create_and_apply_action(
                agent_id="agent_1", action_type="syn_protect",
                action_params={"protect_id": "inc_x"}, actor="admin")  # thiếu confirmed


@pytest.mark.asyncio
async def test_syn_protect_dispatches_command_with_ttl(mock_db):
    service = _service(mock_db)
    captured = {}

    async def fake_push(cmd_id, agent_id):
        captured["pushed"] = (cmd_id, agent_id)

    with patch("app.services.response.response_action_service.command_dispatcher.push_command", fake_push):
        action = await service.create_and_apply_action(
            agent_id="agent_1", action_type="syn_protect", incident_id="inc_x", actor="admin",
            auto_rollback_seconds=600,
            action_params={"protect_id": "inc_x", "ttl_seconds": 600, "port": 80, "confirmed": True})

    assert action.status == "pending"
    assert action.action_type == "syn_protect"
    # Stateful: Manager hẹn tự gỡ (auto_rollback_at được đặt).
    assert action.auto_rollback_at is not None
    # Lệnh gửi xuống Agent đúng loại.
    added_cmd = service.cmd_repo.add.call_args[0][0]
    assert added_cmd.action == "syn_protect"
    assert added_cmd.payload.get("port") == 80 and added_cmd.payload.get("protect_id") == "inc_x"
    assert captured.get("pushed") == (added_cmd.id, "agent_1")


def test_compensation_action_is_syn_unprotect(mock_db):
    svc = SnapshotService(mock_db)
    comp = svc.get_compensation_action("syn_protect", {"protect_id": "inc_x"}, {})
    assert comp["command_action"] == "syn_unprotect"
    assert comp["payload"]["protect_id"] == "inc_x"
