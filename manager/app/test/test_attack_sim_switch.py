"""Công tắc mô phỏng tấn công phía Manager: API /attack từ chối khi tắt."""
import pytest
from fastapi import HTTPException

from app.core.config import settings
from app.routers.v1.attack_router import attack_sim_status, launch_syn_flood
from app.schemas.attack import AttackRequestDTO


async def test_status_reports_disabled_by_default(monkeypatch):
    monkeypatch.setattr(settings, "ATTACK_SIM_ENABLED", False)
    out = await attack_sim_status()
    assert out == {"enabled": False}


async def test_status_reports_enabled(monkeypatch):
    monkeypatch.setattr(settings, "ATTACK_SIM_ENABLED", True)
    out = await attack_sim_status()
    assert out == {"enabled": True}


async def test_launch_refused_when_disabled(monkeypatch):
    monkeypatch.setattr(settings, "ATTACK_SIM_ENABLED", False)
    dto = AttackRequestDTO(target_agent_id="a1", target_ip="192.0.2.1", target_port=80, duration=5)
    with pytest.raises(HTTPException) as exc:
        await launch_syn_flood(dto, db=None)
    assert exc.value.status_code == 403
