"""Kênh tin giữa các Manager (LARP_CLUSTER_EVENTS): chỉ chở MÃ sự kiện, không chở nội dung sự cố; tắt cờ thì không
làm gì; tin của chính mình bị bỏ qua; xóa bộ đệm theo tin của Manager kia không dội ngược lại."""
import asyncio
import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.services.core import cluster_events

pytestmark = pytest.mark.asyncio


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ("LARP_CLUSTER_EVENTS", "LARP_MANAGER_ID"):
        monkeypatch.delenv(name, raising=False)
    yield
    cluster_events.stop()


@pytest.fixture
def events_on(monkeypatch):
    monkeypatch.setenv("LARP_CLUSTER_EVENTS", "1")
    monkeypatch.setenv("LARP_MANAGER_ID", "manager")
    monkeypatch.setattr(cluster_events, "_wake", asyncio.Event())
    cluster_events._outbox.clear()
    yield cluster_events._outbox
    cluster_events._outbox.clear()


async def test_flag_off_queues_nothing(monkeypatch):
    monkeypatch.setattr(cluster_events, "_wake", asyncio.Event())
    cluster_events.dashboard({"type": "ACCESS_CONTROL_UPDATED", "payload": {"target_ip": "203.0.113.9"}})
    cluster_events.run_event("run_1")
    cluster_events.invalidate("rule_engine")
    assert cluster_events._outbox == {}


async def test_dashboard_relay_carries_codes_not_incident_content(events_on):
    cluster_events.dashboard({"type": "ACCESS_CONTROL_UPDATED", "payload": {
        "target_ip": "203.0.113.9", "incident_id": "inc_1", "reason": "reverse shell từ 172.16.212.3"}})
    cluster_events.dashboard({"type": "ACTIVITY_UPDATED", "agent_id": "agent-lab", "stream": "PROCESS_LIST", "version": "v7"})
    cluster_events.dashboard({"type": "heartbeat", "agent_id": "agent-lab", "cpu": 3})
    wire = json.dumps(list(events_on.values()), ensure_ascii=False)
    assert "203.0.113.9" not in wire and "inc_1" not in wire and "reverse shell" not in wire and "172.16.212.3" not in wire
    assert {"k": "d", "t": "ACCESS_CONTROL_UPDATED"} in events_on.values()
    assert {"k": "d", "t": "ACTIVITY_UPDATED", "a": "agent-lab", "s": "PROCESS_LIST", "v": "v7"} in events_on.values()
    assert len(events_on) == 2                              # heartbeat không được chuyển


async def test_repeated_events_are_merged_before_sending(events_on):
    for _ in range(50):
        cluster_events.run_event("run_1")
    assert list(events_on.values()) == [{"k": "r", "id": "run_1"}]


async def test_own_messages_are_ignored_and_other_managers_messages_reach_local_browsers(events_on, monkeypatch):
    from app.websocket.dashboard_connection_manager import dashboard_manager
    browser = MagicMock()
    browser.send_json = AsyncMock()
    monkeypatch.setattr(dashboard_manager, "active_connections", [browser])
    await cluster_events.handle(json.dumps({"k": "d", "t": "INCIDENT_NEW", "a": "agent-lab", "o": "manager"}))
    browser.send_json.assert_not_called()                   # tin của chính mình
    await cluster_events.handle(json.dumps({"k": "d", "t": "INCIDENT_NEW", "a": "agent-lab", "o": "manager2"}))
    browser.send_json.assert_awaited_once_with({"type": "INCIDENT_NEW", "relayed": True, "agent_id": "agent-lab"})
    assert events_on == {}                                  # phát lại tại chỗ không được dội ngược sang kênh
    await cluster_events.handle("not json")                 # tin hỏng: bỏ qua, không lỗi


async def test_local_broadcast_goes_to_browsers_and_to_the_other_manager(events_on, monkeypatch):
    from app.websocket.dashboard_connection_manager import dashboard_manager
    browser = MagicMock()
    browser.send_json = AsyncMock()
    monkeypatch.setattr(dashboard_manager, "active_connections", [browser])
    message = {"type": "POLICY_TRIGGERED", "payload": {"ip": "203.0.113.9"}}
    await dashboard_manager.broadcast(message)
    browser.send_json.assert_awaited_once_with(message)     # trình duyệt tại chỗ nhận đủ nội dung như trước
    assert list(events_on.values()) == [{"k": "d", "t": "POLICY_TRIGGERED"}]


async def test_cache_invalidation_is_relayed_without_echo(events_on):
    from app.services.rule_engine import rule_engine
    rule_engine._cache_loaded_at, rule_engine._cached_rules = 123.0, ["stale"]
    rule_engine.invalidate_cache()                          # người dùng bật/tắt luật ở Manager này
    assert events_on == {"i:rule_engine": {"k": "i", "n": "rule_engine"}}
    events_on.clear()
    rule_engine._cache_loaded_at, rule_engine._cached_rules = 123.0, ["stale"]
    await cluster_events.handle(json.dumps({"k": "i", "n": "rule_engine", "o": "manager2"}))
    assert rule_engine._cache_loaded_at == 0.0 and rule_engine._cached_rules == []
    assert events_on == {}                                  # xóa theo tin của Manager kia thì không báo ngược lại


async def test_cancel_reaches_the_manager_running_the_model_call(events_on, monkeypatch):
    from app.services.ai import risk_analyst
    cancelled = []
    monkeypatch.setattr(risk_analyst, "cancel_model_call", lambda run_id: cancelled.append(run_id) or True)
    await cluster_events.handle(json.dumps({"k": "c", "id": "run_9", "o": "manager2"}))
    assert cancelled == ["run_9"]
