"""CONN_EVENT: event-driven inbound-connection observations from the Agent's conntrack
connector (conn_events.py) reach the same risk-scoring pipeline as TELEMETRY_RISK."""
import json

import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from fastapi import WebSocketDisconnect

from app.websocket.agent_ws import agent_websocket_endpoint

pytestmark = pytest.mark.asyncio


def _session_factory(mock_session):
    """AsyncSessionLocal() must return an object whose `async with ... as session`
    yields mock_session itself, so assertions on mock_session see the real calls."""
    mock_session.__aenter__ = AsyncMock(return_value=mock_session)
    mock_session.__aexit__ = AsyncMock(return_value=None)
    return MagicMock(return_value=mock_session)


async def test_conn_event_ws_handling_scores_flows_and_acks():
    mock_ws = MagicMock()
    mock_ws.query_params = {"agent_id": "test-agent-001"}

    conn_event_msg = {
        "type": "CONN_EVENT",
        "wait_ack": True,
        "payload": {
            "agent_id": "test-agent-001",
            "collector": "conntrack_connector",
            "dropped": 0,
            "events": [
                {"src_ip": "10.0.0.101", "src_port": 8181, "dst_ip": "10.0.0.66", "dst_port": 54321,
                 "protocol": "TCP", "direction": "inbound", "direction_basis": "conntrack_event",
                 "status": "SYN-RECV", "observed_at": "2026-12-10T00:00:00+00:00",
                 "attribution": "conntrack_event", "source": "conntrack_connector"},
            ],
        },
    }

    mock_ws.receive_text = AsyncMock(side_effect=[json.dumps(conn_event_msg), WebSocketDisconnect()])
    mock_ws.send_json = AsyncMock()

    mock_record = MagicMock()
    mock_record.score = 65.0
    mock_risk_service = MagicMock()
    mock_risk_service.process_risk = AsyncMock(return_value=mock_record)

    mock_session = AsyncMock()
    mock_session.commit = AsyncMock()
    mock_session.add_all = MagicMock()
    mock_session.flush = AsyncMock()

    with patch("app.websocket.agent_ws.connection_manager.connect", AsyncMock()), \
         patch("app.websocket.agent_ws.connection_manager.disconnect", MagicMock()), \
         patch("app.websocket.agent_ws.AsyncSessionLocal", _session_factory(mock_session)), \
         patch("app.websocket.agent_ws.RiskAssessmentService", return_value=mock_risk_service), \
         patch("app.websocket.agent_ws.command_dispatcher.pull_pending_commands", AsyncMock(return_value=[])):

        await agent_websocket_endpoint(mock_ws)

        mock_session.add_all.assert_called_once()
        flows = mock_session.add_all.call_args[0][0]
        assert len(flows) == 1
        assert flows[0].src_ip == "10.0.0.101" and flows[0].src_port == 8181
        assert flows[0].dst_ip == "10.0.0.66" and flows[0].dst_port == 54321
        assert flows[0].socket_evidence["direction"] == "inbound"
        assert flows[0].socket_evidence["status"] == "SYN-RECV"

        mock_risk_service.process_risk.assert_awaited_once()
        _, kwargs = mock_risk_service.process_risk.call_args
        assert kwargs["agent_id"] == "test-agent-001"
        assert len(kwargs["flow_observations"]) == 1

        mock_ws.send_json.assert_called_once_with({"status": "ack", "count": 1})


async def test_conn_event_with_no_events_does_not_touch_risk_pipeline():
    mock_ws = MagicMock()
    mock_ws.query_params = {"agent_id": "test-agent-001"}
    mock_ws.receive_text = AsyncMock(side_effect=[
        json.dumps({"type": "CONN_EVENT", "wait_ack": True,
                    "payload": {"agent_id": "test-agent-001", "events": []}}),
        WebSocketDisconnect(),
    ])
    mock_ws.send_json = AsyncMock()

    mock_session = AsyncMock()
    mock_session.add_all = MagicMock()
    mock_risk_service = MagicMock()
    mock_risk_service.process_risk = AsyncMock()

    with patch("app.websocket.agent_ws.connection_manager.connect", AsyncMock()), \
         patch("app.websocket.agent_ws.connection_manager.disconnect", MagicMock()), \
         patch("app.websocket.agent_ws.AsyncSessionLocal", _session_factory(mock_session)), \
         patch("app.websocket.agent_ws.RiskAssessmentService", return_value=mock_risk_service), \
         patch("app.websocket.agent_ws.command_dispatcher.pull_pending_commands", AsyncMock(return_value=[])):

        await agent_websocket_endpoint(mock_ws)

        mock_session.add_all.assert_not_called()
        mock_risk_service.process_risk.assert_not_awaited()
        mock_ws.send_json.assert_called_once_with({"status": "ack", "count": 0})


async def test_conn_event_rejects_mismatched_agent_id():
    """Connect as the unauthenticated/"unknown" identity (so the outer envelope guard, which
    independently rejects a claim that disagrees with an authenticated connection's own
    agent_id, does not short-circuit this) to exercise _handle_conn_event's own agent-id
    cross-check in isolation."""
    mock_ws = MagicMock()
    mock_ws.query_params = {}
    mock_ws.receive_text = AsyncMock(side_effect=[
        json.dumps({"type": "CONN_EVENT", "payload": {"agent_id": "someone-else", "events": []}}),
        WebSocketDisconnect(),
    ])
    mock_ws.send_json = AsyncMock()
    mock_session = AsyncMock()

    with patch("app.websocket.agent_ws.connection_manager.connect", AsyncMock()), \
         patch("app.websocket.agent_ws.connection_manager.disconnect", MagicMock()), \
         patch("app.websocket.agent_ws.AsyncSessionLocal", _session_factory(mock_session)), \
         patch("app.websocket.agent_ws.command_dispatcher.pull_pending_commands", AsyncMock(return_value=[])):

        await agent_websocket_endpoint(mock_ws)

        mock_ws.send_json.assert_called_once_with({"status": "error", "message": "Invalid conn event Agent"})
