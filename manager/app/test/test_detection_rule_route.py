"""Kiểm thử route Core Risk Rules sau khi tách khỏi ai_rules_router.

Bảo đảm:
- GET /api/v1/rules/detection trả danh sách đủ luật registry (không còn bị
  /rules/{rule_id} của AI rules che → không còn {"error": "Invalid rule_id UUID"}).
- Backfill idempotent: gọi hai lần không tạo trùng, không đổi trạng thái dòng đã có
  (ddos_syn_flood_ml giữ enabled=True).
- GET /api/v1/rules/{uuid} vẫn rơi vào ai_rules_router (route UUID không bị ảnh hưởng).
"""
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.deps import get_db
from app.main import app
from app.models.base import Base
from app.models.detection_rule import DetectionRule
from app.services.detection.risk_rules import create_default_registry

DETECTION_URL = "/api/v1/rules/detection"
REGISTRY_COUNT = len(create_default_registry().get_all_rules())


@pytest.fixture
async def client(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'rules.db'}")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    # Giả lập thực tế: bảng đã có sẵn ddos_syn_flood_ml (bật), do seed SQL riêng.
    async with factory() as session:
        session.add(DetectionRule(
            rule_id="ddos_syn_flood_ml", name="DDoS SYN Flood (Random Forest)",
            description="seed", enabled=True, weight=1.0, base_score=85.0, category="network", config={},
        ))
        await session.commit()

    async def override_get_db():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app), factory
    finally:
        app.dependency_overrides.pop(get_db, None)
        await engine.dispose()


def test_list_returns_full_registry_with_ddos_enabled(client):
    http, _ = client
    resp = http.get(DETECTION_URL)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert isinstance(data, list), f"mong đợi list, nhận: {data!r}"
    assert len(data) == REGISTRY_COUNT == 21, f"số luật = {len(data)}"
    by_id = {r["rule_id"]: r for r in data}
    # Các luật registry tiêu biểu phải có mặt.
    for rid in ("dns_tunneling", "brute_force", "web_attack", "ddos_syn_flood_ml"):
        assert rid in by_id, f"thiếu luật {rid}"
    # Dòng đã có không bị ghi đè: ddos vẫn bật, base_score giữ nguyên 85.
    assert by_id["ddos_syn_flood_ml"]["enabled"] is True
    assert by_id["ddos_syn_flood_ml"]["base_score"] == 85.0


def test_backfill_is_idempotent(client):
    http, _ = client
    first = http.get(DETECTION_URL).json()
    second = http.get(DETECTION_URL).json()
    assert len(first) == len(second) == 21
    # Không tạo trùng rule_id.
    ids = [r["rule_id"] for r in second]
    assert len(ids) == len(set(ids)), "có rule_id trùng sau lần gọi thứ hai"
    # Trạng thái dòng đã có không đổi.
    ddos = next(r for r in second if r["rule_id"] == "ddos_syn_flood_ml")
    assert ddos["enabled"] is True and ddos["base_score"] == 85.0


def test_ai_uuid_route_not_shadowed_by_detection(client):
    http, _ = client
    # /rules/{uuid} phải rơi vào ai_rules_router (trả dict error 'not found'),
    # KHÔNG phải danh sách detection.
    some_uuid = str(uuid.uuid4())
    resp = http.get(f"/api/v1/rules/{some_uuid}")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert isinstance(body, dict), f"route UUID của AI phải trả dict, nhận: {body!r}"
    assert "error" in body and "not found" in body["error"].lower()
    # Và /rules/detection vẫn là danh sách (literal không bị route UUID che).
    assert isinstance(http.get(DETECTION_URL).json(), list)
