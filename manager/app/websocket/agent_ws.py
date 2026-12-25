import re
import asyncio
import ipaddress
import json
import uuid
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from fastapi import WebSocket, WebSocketDisconnect
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.websocket.connection_manager import connection_manager
from app.websocket.dashboard_connection_manager import dashboard_manager
from app.services.rule_engine import rule_engine
from app.services.ai.ai_triage_service import AITriageService
from app.services.ai.auto_triage_guard import should_skip_auto_triage
from app.schemas.heartbeat import HeartbeatDTO
from app.core.response_safety import PROTECTED_COMMANDS, VERIFIED_KILL_COMMANDS
from app.schemas.command_ack import CommandAckDTO
from app.services.agent.agent_service import AgentService
from app.services.agent import process_history
from app.services.detection import web_compromise
from app.services.response import access_control, containment
from app.services.agent.activity import process_identity, record_sample
from app.services.core.command_dispatcher import command_dispatcher
from app.services.detection.risk_assessment_service import RiskAssessmentService
from app.services.detection.risk_rules.brute_force_rule import normalize_auth_event
from app.services.detection.behavior_evidence import (
    REQUEST_ID, address, app_observation, http_fields, observed_time, stable_id,
)
from app.models.process_info import ProcessInfo
from app.repositories.process_info_repository import ProcessInfoRepository
from app.models.flow import Flow
from app.repositories.flow_repository import FlowRepository
from app.models.event import Event
from app.repositories.event_repository import EventRepository
from app.models.agent import Agent
from app.models.incident import Incident
from app.models.response_action import ResponseAction
from app.schemas.enums import IncidentSeverity, IncidentStatus, AgentStatus, CommandStatus
from app.services.common.audit_log_service import ActionAuditLogService
from app.services.common.notification_service import NotificationService
from app.schemas.incident import IncidentCreate
from app.services.incident.incident_service import IncidentService
from app.models.auth_event import AuthEvent
from app.models.web_access_log import WebAccessLog
from app.repositories.web_access_log_repository import WebAccessLogRepository
from app.core.database import AsyncSessionLocal
from app.core.network_security import authenticate_agent, is_enrolled
from app.services.agent import network_service
from app.services.core import presence

logger = logging.getLogger(__name__)


async def _save_process_list(session: AsyncSession, target_agent_id: str, 
                              processes_data: list) -> int:
    """Replace one process snapshot using a batched insert."""
    if not processes_data or not isinstance(processes_data, list):
        return 0
    
    proc_repo = ProcessInfoRepository(session)
    await proc_repo.delete_by_agent(target_agent_id)
    await session.flush()
    
    now_dt = datetime.now(timezone.utc)
    rows = []
    skipped = 0
    
    def safe_str(val, max_len: int, default: str = "") -> str:
        """Truncate string to model max length."""
        if val is None:
            return default
        s = str(val).replace("\x00", "")
        return s[:max_len] if len(s) > max_len else s
    
    def safe_int(val, default=None):
        try:
            return int(val) if val is not None else default
        except (ValueError, TypeError, OverflowError):
            return default
    
    def safe_float(val, default=0.0):
        try:
            return float(val) if val is not None else default
        except (ValueError, TypeError, OverflowError):
            return default
    
    for proc_item in processes_data:
        # Skip invalid pid
        pid = safe_int(proc_item.get("pid")) if isinstance(proc_item, dict) else None
        if pid is None or not 0 <= pid < 2**31:
            skipped += 1
            continue
        
        try:
            parent_pid = safe_int(
                proc_item.get("parent_pid") 
                if proc_item.get("parent_pid") is not None 
                else proc_item.get("ppid")
            )
            
            if parent_pid is not None and not 0 <= parent_pid < 2**31:
                parent_pid = None
            cmd_raw = proc_item.get("cmdline") or ""
            if isinstance(cmd_raw, list):
                cmdline_str = " ".join(str(x) for x in cmd_raw)
            else:
                cmdline_str = str(cmd_raw)
            
            # ⚠️ CRITICAL: Truncate mọi string theo model limit
            pinfo = ProcessInfo(
                id=f"proc_{uuid.uuid4().hex[:12]}",
                agent_id=target_agent_id,
                pid=pid,
                parent_pid=parent_pid,
                process_start_time=safe_float(proc_item.get("process_start_time"), None),
                name=safe_str(proc_item.get("name"), 128, "unknown"),
                exe=safe_str(
                    proc_item.get("exe") or proc_item.get("path"), 512
                ),
                exe_path=safe_str(
                    proc_item.get("exe_path") or proc_item.get("exe") 
                    or proc_item.get("path"), 512
                ) or None,
                cmdline=safe_str(cmdline_str, 1024),
                cpu_percent=safe_float(
                    proc_item.get("cpu_percent") or proc_item.get("cpu")
                ),
                memory_percent=safe_float(
                    proc_item.get("memory_percent") or proc_item.get("ram")
                ),
                is_suspicious=bool(proc_item.get("is_suspicious", False)),
                hash=safe_str(proc_item.get("hash"), 128) or None,
                created_at=now_dt,
            )
            
            rows.append(pinfo)
        except Exception as e:
            logger.warning(
                f"[PROCESS_LIST] Skip pid={proc_item.get('pid')} "
                f"name={proc_item.get('name')}: {type(e).__name__}: {e}"
            )
            skipped += 1
            continue
    
    if rows:
        session.add_all(rows)
        await session.flush()
    count = len(rows)
    if skipped > 0:
        logger.warning(
            f"[PROCESS_LIST] {target_agent_id}: saved={count}, skipped={skipped}"
        )
    
    return count



async def _handle_heartbeat(agent_id: str, data: dict, session: AsyncSession) -> Tuple[Optional[dict], str]:
    payload = data.get("payload", {})
    if not payload.get("agent_id"):
        payload["agent_id"] = agent_id
    capabilities = payload.pop("capabilities", None)  # newer Agents; older ones simply do not report
    if capabilities is not None and payload.get("agent_id") == agent_id:
        containment.record_capabilities(agent_id, capabilities)
    dto = HeartbeatDTO(**payload)
    active_agent_id = dto.agent_id or agent_id
    agent_svc = AgentService(session)
    agent = await agent_svc.process_heartbeat(dto)
    if isinstance(getattr(agent, "decommissioned_at", None), datetime):
        return {"status": "ack", "message": "Agent decommissioned", "pending_commands": []}, active_agent_id
    if str(dto.platform).lower() in {"windows", "darwin"}:
        await network_service.mark_unsupported(session, active_agent_id, dto.platform.lower())
    from app.services.vuln_intel import assessment as _assessment
    _assessment.on_heartbeat(active_agent_id, dto.platform)  # onboarding check, scheduled off this handler

    pending_cmds = await command_dispatcher.pull_pending_commands(active_agent_id, session)
    response_payload = {
        "status": "ack",
        "message": "Heartbeat processed",
        "pending_commands": [
            {"command_id": c.id, "action": c.action, "payload": c.payload}
            for c in pending_cmds
        ]
    }
    return response_payload, active_agent_id


async def _run_ai_triage(incident_id: str):
    """Background task: Chạy AI triage an toàn không block WebSocket, có sleep và retry loop để đảm bảo commit."""
    logger.info(f"Hook: Triggering AI Triage for {incident_id}")
    await asyncio.sleep(0.8)

    for attempt in range(1, 6):
        try:
            # Short session: check if incident exists and commit/close immediately
            async with AsyncSessionLocal() as session:
                inc = await session.get(Incident, incident_id)
                if not inc:
                    if attempt < 5:
                        logger.warning(
                            f"Incident {incident_id} not found in DB yet (attempt {attempt}/5), retrying in 1.0s..."
                        )
                        await asyncio.sleep(1.0)
                        continue
                    else:
                        logger.error(
                            f"Incident {incident_id} not found after 5 attempts. Aborting AI triage."
                        )
                        return
                incident_severity = inc.severity

            # Chống dội: bỏ qua auto-triage nếu vừa triage sự cố này trong cooldown và chưa leo thang.
            if should_skip_auto_triage(incident_id, incident_severity):
                return

            # DB connection released to pool before running AI triage LLM call
            service = AITriageService()
            logger.info(f"Executing analyze_incident for {incident_id}...")
            analysis = await service.analyze_incident(incident_id)
            if analysis:
                logger.info(f"AI triage completed successfully for incident {incident_id}")
                try:
                    await dashboard_manager.broadcast({
                        "type": "AI_ANALYSIS_COMPLETED",
                        "event": "AI_ANALYSIS_COMPLETED",
                        "incident_id": incident_id,
                        "data": {
                            "id": analysis.id,
                            "summary": analysis.summary,
                            "confidence": analysis.confidence,
                            "mitre_techniques": analysis.mitre_techniques,
                            "root_cause": analysis.root_cause
                        }
                    })
                except Exception as b_err:
                    logger.debug(f"Dashboard broadcast AI analysis failed: {b_err}")
            else:
                logger.warning(f"AI triage returned no analysis for incident {incident_id}")
            return
        except Exception as e:
            logger.error(f"AI Triage failed: {e}", exc_info=True)
            if attempt < 5:
                await asyncio.sleep(1.0)


async def _evaluate_incident_rules(agent_id: str, telemetry: dict, session: AsyncSession) -> None:
    incidents = await rule_engine.evaluate({**telemetry, "agent_id": agent_id}, session)
    if not incidents:
        return

    message = {
        "type": "INCIDENT_NEW",
        "data": [
            {
                "id": incident.id,
                "title": incident.title,
                "severity": incident.severity.value,
                "risk_score": incident.risk_score,
                "agent_id": agent_id,
            }
            for incident in incidents
        ],
    }
    context = getattr(session, "info", {})
    if context.get("defer_incident_events") is True:
        context.setdefault("dashboard_events", []).append(message)
        context.setdefault("new_incident_ids", []).extend(incident.id for incident in incidents)
        return
    for incident in incidents:
        asyncio.create_task(_run_ai_triage(incident.id))
    await dashboard_manager.broadcast(message)


async def _record_process_history(session: AsyncSession, agent_id: str, observations, exits=()) -> None:
    """History is supplementary: a failure here must not roll back the snapshot being processed."""
    try:
        async with session.begin_nested():
            await process_history.record(session, agent_id, observations)
            if exits:
                await process_history.record_exits(session, agent_id, exits)
    except Exception:
        logger.exception("Process history update failed for Agent '%s'", agent_id)


async def _correlate_web_chain(session: AsyncSession, agent_id: str) -> None:
    """Multi-stage web compromise correlation (deterministic); isolated from the triggering message."""
    try:
        async with session.begin_nested():
            await web_compromise.correlate(session, agent_id)
    except Exception:
        logger.exception("Web compromise correlation failed for Agent '%s'", agent_id)


async def _handle_blocklist_state(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    payload = data.get("payload")
    if not isinstance(payload, dict) or payload.get("agent_id", agent_id) != agent_id:
        return {"status": "error", "message": "Invalid blocklist state Agent"}
    await access_control.expire(session, agent_id)
    await access_control.reconcile(session, agent_id, payload, source="periodic")
    return {"status": "ack"} if data.get("wait_ack") else None


async def _handle_process_event(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    """Kernel exec/exit observations (Agent proc connector) recorded into process history."""
    payload = data.get("payload")
    if not isinstance(payload, dict) or payload.get("agent_id", agent_id) != agent_id:
        return {"status": "error", "message": "Invalid process event Agent"}
    events = [e for e in (payload.get("events") or [])[:2000] if isinstance(e, dict)]
    observations = []
    for event in events:
        if event.get("event") != "exec" or event.get("access_denied"):
            continue
        observations.append(("exec_event", event))
        if isinstance(event.get("parent"), dict):
            observations.append(("exec_parent", event["parent"]))
    exits = [e for e in events if e.get("event") == "exit"]
    await _record_process_history(session, agent_id, observations, exits)
    if observations:
        await _correlate_web_chain(session, agent_id)
        # Sigma process_creation rules also run on exec events: a shell that lives for a fraction of a
        # second never reaches the periodic snapshot, but its exec event carries the parent read from
        # /proc. Monitor hits and incidents are deduplicated on (pid, process_start_time), so a process
        # seen both here and in a later snapshot is counted once.
        execs = [event for kind, event in observations if kind == "exec_event"]
        stamps = [str(e["observed_at"]) for e in execs if e.get("observed_at")]
        try:
            await _evaluate_incident_rules(agent_id, {"exec_events": execs, "timestamp": max(stamps, default=None)},
                                           session)
        except Exception:
            logger.exception("rule_engine failed on exec events for agent '%s'", agent_id)
    process_history.COLLECTOR_STATUS[agent_id] = {
        "collector": "proc_connector" if payload.get("available") else "polling_only",
        "error": str(payload.get("error"))[:200] if payload.get("error") else None,
        "dropped": payload.get("dropped") if type(payload.get("dropped")) is int else None,
        "received_at": datetime.now(timezone.utc).isoformat(),
    }
    if payload.get("dropped"):
        logger.warning("Agent '%s' process connector dropped %s event batch(es)", agent_id, payload["dropped"])
    return {"status": "ack", "count": len(observations)} if data.get("wait_ack") else None


async def _handle_process_list(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    payload = data.get("payload", {})
    target_agent_id = payload.get("agent_id", agent_id)
    procs_data = payload.get("processes", [])
    accepted = await record_sample(session, target_agent_id, "process", payload, procs_data)
    if accepted is False:
        return {"status": "ack", "count": 0, "message": "Observation already superseded"} if data.get("wait_ack", True) else None
    if accepted and not procs_data and payload["activity_sample"].get("complete") is True:
        await ProcessInfoRepository(session).delete_by_agent(target_agent_id)
    saved_count = await _save_process_list(session, target_agent_id, procs_data)
    logger.info(f"Saved {saved_count} processes for agent '{target_agent_id}' via PROCESS_LIST")
    if isinstance(procs_data, list) and target_agent_id == agent_id:
        await _record_process_history(session, agent_id, [("snapshot", p) for p in procs_data])
        await _correlate_web_chain(session, agent_id)

    try:
        await _evaluate_incident_rules(target_agent_id, payload, session)
    except Exception as e:
        if accepted:
            raise
        logger.error(f"rule_engine hook failed on PROCESS_LIST for agent '{target_agent_id}': {e}", exc_info=True)

    if data.get("wait_ack", True):
        return {
            "status": "ack",
            "message": "Process list stored successfully",
            "count": saved_count
        }
    return None


def _flows_from_connections(target_agent_id: str, conns: Any) -> List[Flow]:
    """Build Flow rows from a list of agent-reported connection observations.

    Shared by TELEMETRY_RISK's periodic socket poll and CONN_EVENT's event-driven
    conntrack observations (conn_events.py) so both land in the same shape the
    Detection Engine's risk rules (e.g. network_scan_rule) read from the Flow table.
    """
    flows: List[Flow] = []
    if not isinstance(conns, list):
        return flows
    now_dt = datetime.now(timezone.utc)
    for conn in conns[:200]:
        if not isinstance(conn, dict):
            continue
        try:
            source = str(ipaddress.ip_address(conn.get("src_ip") or "0.0.0.0"))
            destination = str(ipaddress.ip_address(conn.get("dst_ip")))
            src_port = int(conn.get("src_port") or 0)
            dst_port = int(conn["dst_port"])
            if not 0 <= src_port <= 65535 or not 0 < dst_port <= 65535:
                continue
            socket_evidence = None
            if conn.get("attribution") or conn.get("direction") in ("inbound", "outbound"):
                socket_evidence = {key: conn[key] for key in (
                    "status", "direction", "direction_basis", "observed_at", "first_seen", "inode", "socket_id", "tcp_flags",
                    "holders", "originator_pid",
                    "attribution", "attribution_reason", "interfaces", "overlay", "bytes_sent", "bytes_received",
                ) if key in conn}
            pid = conn.get("pid")
            flows.append(Flow(
                id=f"flow_{uuid.uuid4().hex[:12]}", agent_id=target_agent_id,
                src_ip=source, dst_ip=destination, src_port=src_port, dst_port=dst_port,
                protocol=str(conn.get("protocol") or "TCP")[:16],
                bytes_sent=0 if socket_evidence else min(2**31 - 1, max(0, int(conn.get("bytes_sent") or 0))),
                packets_sent=0 if socket_evidence else min(2**31 - 1, max(0, int(conn.get("packets_sent") or 1))),
                start_time=now_dt, end_time=now_dt, created_at=now_dt,
                process_name=str(conn.get("process_name") or conn.get("process") or "unknown")[:128],
                pid=pid if type(pid) is int and 0 < pid < 2**31 else None, socket_evidence=socket_evidence,
            ))
        except (KeyError, ValueError, TypeError, OverflowError):
            logger.debug("Skipping malformed socket observation for Agent %s", target_agent_id)
    return flows


async def _handle_conn_event(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    """Event-driven inbound TCP observations (Agent conntrack connector, see agent/conn_events.py).

    The kernel reports a new connection the instant it sees the first SYN, so a fast port
    scan (``nmap -sT``/``-sS``) is captured even though each probe's socket may live only
    microseconds — far shorter than the Agent's 15 s socket_telemetry poll interval would
    need to reliably sample it. Flows built here go through the same risk-scoring pipeline
    as TELEMETRY_RISK (RiskAssessmentService.process_risk), so a scan can raise an incident
    without waiting for the next periodic poll.
    """
    payload = data.get("payload")
    if not isinstance(payload, dict) or payload.get("agent_id", agent_id) != agent_id:
        return {"status": "error", "message": "Invalid conn event Agent"}
    events = [e for e in (payload.get("events") or [])[:500] if isinstance(e, dict)]
    flows = _flows_from_connections(agent_id, events)
    if flows:
        session.add_all(flows)
        await session.flush()
    collector = str(payload.get("collector") or "conntrack_connector")[:64]
    if payload.get("dropped"):
        logger.warning("Agent '%s' %s dropped %s event(s)", agent_id, collector, payload["dropped"])
    if payload.get("suppressed"):
        logger.info("Agent '%s' %s capped %s repeated probe(s) beyond the per-source port limit",
                    agent_id, collector, payload["suppressed"])
    if flows:
        risk_service = RiskAssessmentService(session)
        record = await risk_service.process_risk(agent_id=agent_id, data={"agent_id": agent_id}, flow_observations=flows)
        logger.info(f"Calculated risk score {record.score} for agent '{agent_id}' (conn event, {len(flows)} flow(s))")
    return {"status": "ack", "count": len(flows)} if data.get("wait_ack") else None


async def _handle_telemetry_risk(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    payload = data.get("payload", {})
    target_agent_id = payload.get("agent_id", agent_id)
    if target_agent_id != agent_id:
        return {"status": "error", "message": "Invalid telemetry Agent"}
    platform_name = payload.get("platform", "linux")
    logger.info(f"Processing TELEMETRY_RISK for agent '{target_agent_id}' (platform: {platform_name})")

    conns = payload.get("network_connections")
    accepted = await record_sample(session, target_agent_id, "socket", payload, conns)
    if accepted is False:
        return {"status": "ack", "message": "Observation already superseded"} if data.get("wait_ack", True) else None
    flows = _flows_from_connections(target_agent_id, conns)
    if flows:
        session.add_all(flows)

    procs = payload.get("process_list")
    await _record_process_history(session, target_agent_id, [
        *[("snapshot", p) for p in (procs if isinstance(procs, list) else [])],
        *process_history.socket_processes(conns if isinstance(conns, list) else []),
    ])
    await _correlate_web_chain(session, target_agent_id)

    try:
        await _evaluate_incident_rules(target_agent_id, payload, session)
    except Exception as e:
        if accepted:
            raise
        logger.error(f"rule_engine hook failed for agent '{target_agent_id}': {e}", exc_info=True)

    risk_service = RiskAssessmentService(session)
    inbound = [row for row in flows if (row.socket_evidence or {}).get("direction") == "inbound"]
    record = await risk_service.process_risk(
        agent_id=target_agent_id,
        data=payload,
        **({"flow_observations": inbound} if inbound else {}),
    )
    logger.info(f"Calculated risk score {record.score} for agent '{target_agent_id}'")
    if data.get("wait_ack", True):
        return {
            "status": "ack",
            "message": "Risk telemetry processed",
            "score": record.score
        }
    return None


async def _handle_flow_stats(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    payload = data.get("payload", {})
    target_agent_id = payload.get("agent_id", agent_id)
    bytes_sent = int(payload.get("bytes_sent_delta", 0))
    packets_sent = int(payload.get("packets_sent_delta", 0))
    tcp_pkts = int(payload.get("tcp_packets_delta", 0))
    udp_pkts = int(payload.get("udp_packets_delta", 0))
    agent_ip = str(payload.get("ip_address") or "192.168.10.10")
    process_name = payload.get("process_name") or payload.get("process")
    pid = payload.get("pid")
    now_dt = datetime.now(timezone.utc)

    flow_repo = FlowRepository(session)
    if tcp_pkts > 0 or (tcp_pkts == 0 and udp_pkts == 0):
        tcp_bytes = int(bytes_sent * (tcp_pkts / max(1, tcp_pkts + udp_pkts))) if (tcp_pkts + udp_pkts) > 0 else bytes_sent
        flow_tcp = Flow(
            id=f"flow_{uuid.uuid4().hex[:12]}",
            src_ip=agent_ip,
            dst_ip="192.168.10.1",
            src_port=0,
            dst_port=80,
            protocol="TCP",
            bytes_sent=tcp_bytes,
            packets_sent=tcp_pkts or packets_sent,
            start_time=now_dt,
            end_time=now_dt,
            agent_id=target_agent_id,
            created_at=now_dt,
            process_name=process_name,
            pid=pid
        )
        await flow_repo.add(flow_tcp)

    if udp_pkts > 0:
        udp_bytes = int(bytes_sent * (udp_pkts / max(1, tcp_pkts + udp_pkts)))
        flow_udp = Flow(
            id=f"flow_{uuid.uuid4().hex[:12]}",
            src_ip=agent_ip,
            dst_ip="192.168.10.1",
            src_port=0,
            dst_port=53,
            protocol="UDP",
            bytes_sent=udp_bytes,
            packets_sent=udp_pkts,
            start_time=now_dt,
            end_time=now_dt,
            agent_id=target_agent_id,
            created_at=now_dt,
            process_name=process_name,
            pid=pid
        )
        await flow_repo.add(flow_udp)

    flow_items = payload.get("flows") or payload.get("connections") or []
    if isinstance(flow_items, list) and flow_items:
        for flow_data in flow_items:
            f = Flow(
                id=f"flow_{uuid.uuid4().hex[:12]}",
                src_ip=flow_data.get("src_ip") or agent_ip,
                dst_ip=flow_data.get("dst_ip") or "192.168.10.1",
                src_port=int(flow_data.get("src_port") or 0),
                dst_port=int(flow_data.get("dst_port") or 80),
                protocol=flow_data.get("protocol") or "TCP",
                bytes_sent=int(flow_data.get("bytes_sent") or 0),
                packets_sent=int(flow_data.get("packets_sent") or 1),
                start_time=now_dt,
                end_time=now_dt,
                agent_id=target_agent_id,
                created_at=now_dt,
                process_name=flow_data.get("process_name") or flow_data.get("process"),
                pid=flow_data.get("pid")
            )
            await flow_repo.add(f)

    logger.info(f"Recorded FLOW_STATS for agent '{target_agent_id}': {packets_sent} pkts, {bytes_sent} bytes")
    if data.get("wait_ack", True):
        return {"status": "ack", "message": "Flow stats processed"}
    return None


async def _handle_fim_alert(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    payload = data.get("payload", {})
    target_agent_id = payload.get("agent_id", agent_id)
    file_path = str(payload.get("file_path", ""))
    action = str(payload.get("action", "MODIFIED"))
    now_dt = datetime.now(timezone.utc)

    fim_event = Event(
        id=f"evt_{uuid.uuid4().hex[:12]}",
        agent_id=target_agent_id,
        event_type="FIM_ALERT",
        severity=IncidentSeverity.HIGH,
        source="AGENT_FIM",
        details=payload,
        processed=False,
        created_at=now_dt
    )
    event_repo = EventRepository(session)
    await event_repo.add(fim_event)

    await _evaluate_incident_rules(target_agent_id, {"file_changes": [payload]}, session)

    logger.info(f"Recorded FIM_ALERT for agent '{target_agent_id}' on {file_path} ({action})")
    if data.get("wait_ack", True):
        return {"status": "ack", "message": "FIM alert processed"}
    return None




async def _handle_command_ack(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    payload = data.get("payload", {})
    from app.models.command import Command as _Command
    access_cmd = await session.get(_Command, payload.get("command_id")) if isinstance(payload.get("command_id"), str) else None
    from app.services.vuln_intel import assessment as _assessment
    if access_cmd is not None and access_cmd.action == _assessment.INVENTORY_COMMAND:
        # Read-only inventory task: the ACK only says collection started; the inventory itself completes it.
        if access_cmd.agent_id != agent_id:
            return {"status": "error", "message": "Invalid command acknowledgement"}
        ok = payload.get("status") == "success"
        access_cmd.acknowledge(CommandStatus.SUCCESS if ok else CommandStatus.FAILED,
                               None if ok else str(payload.get("error_message") or "")[:500] or None)
        if not ok:
            await _assessment.command_failed(session, agent_id, access_cmd, payload.get("error_message"))
        await session.flush()
        return {"status": "ack", "message": "Inventory request acknowledged"}
    if access_cmd is not None and (access_cmd.payload or {}).get("containment_id"):
        if access_cmd.agent_id != agent_id:
            return {"status": "error", "message": "Invalid command acknowledgement"}
        await containment.handle_ack(session, agent_id, access_cmd, payload)  # late receipts after TIMEOUT included
        await session.flush()
        return {"status": "ack", "message": "Containment receipt recorded"}
    if access_cmd is not None and access_cmd.action in access_control.ACTIONS:
        if access_cmd.agent_id != agent_id:
            return {"status": "error", "message": "Invalid command acknowledgement"}
        # Applied even after TIMEOUT: a late receipt is the evidence of what actually ran.
        await access_control.handle_ack(session, agent_id, access_cmd, payload)
        await session.flush()
        return {"status": "ack", "message": "Access control receipt recorded"}
    dto = CommandAckDTO(**payload)
    from app.models.command import Command
    existing = await session.get(Command, dto.command_id)
    if existing and (existing.agent_id != agent_id or existing.action in network_service.ACTIONS):
        return {"status": "error", "message": "Invalid command acknowledgement"}
    if existing and existing.action in VERIFIED_KILL_COMMANDS and dto.status == CommandStatus.SUCCESS:
        target = (existing.payload or {}).get("pid")
        killed = payload.get("killed_pids")
        if payload.get("validation") != "validated" or not isinstance(killed, list) or target not in killed:
            dto.status = CommandStatus.FAILED
            dto.error_message = "Process validation or verified exit missing from Agent ACK"
    if existing and existing.action in PROTECTED_COMMANDS and existing.status != CommandStatus.SENT:
        return {"status": "ack", "message": "Response command no longer awaiting acknowledgement"}
    cmd = await command_dispatcher.verify_execution(dto, session)
    if not cmd:
        logger.warning(f"Command ack received for unknown command '{dto.command_id}' on agent '{agent_id}'")
        return {"status": "ack", "message": "Command ack recorded (command not found)"}

    target_agent_id = cmd.agent_id or agent_id

    # Find associated ResponseAction
    action = None
    action_id = (cmd.payload or {}).get("action_id")
    if action_id:
        action = await session.get(ResponseAction, action_id)

    if action and (action.agent_id != target_agent_id or (action.action_params or {}).get("command_id") != cmd.id
                   or action.status != "pending"):
        action = None
    now = datetime.now(timezone.utc)
    agent = await session.get(Agent, target_agent_id)

    if dto.status == CommandStatus.SUCCESS:
        if action:
            action.status = "applied"
            action.applied_at = now

            # Merge live ACK results into snapshot (e.g., exported .reg path, quarantine destination)
            backup_file = payload.get("backup_file")
            quarantine_path = payload.get("quarantine_path")
            sha256 = payload.get("sha256")
            if backup_file or quarantine_path or sha256:
                snap = dict(action.snapshot or {})
                if backup_file:
                    snap["backup_file"] = backup_file
                    reg = dict(snap.get("registry") or {})
                    reg["backup_file"] = backup_file
                    snap["registry"] = reg
                if quarantine_path or sha256:
                    if quarantine_path:
                        snap["quarantine_path"] = quarantine_path
                    f_info = dict(snap.get("file") or {})
                    if quarantine_path:
                        f_info["quarantine_path"] = quarantine_path
                    if sha256:
                        f_info["hash_sha256"] = sha256
                    snap["file"] = f_info
                action.snapshot = snap

            audit_svc = ActionAuditLogService(session)
            await audit_svc.record_event(
                action_id=action.id,
                event="applied",
                actor="agent",
                reason=action.action_params.get("reason"),
                metadata={
                    "command_id": cmd.id, "action_type": action.action_type, "incident_id": action.incident_id,
                    "target_pid": (cmd.payload or {}).get("pid"), "validation": payload.get("validation"),
                    "killed_pids": payload.get("killed_pids"), "result": "success", "executed_at": dto.executed_at.isoformat(),
                }
            )
            logger.info(f"ResponseAction '{action.id}' applied upon ACK success for command '{cmd.id}'.")

        if action and action.incident_id and cmd.action in VERIFIED_KILL_COMMANDS:
            incident = (await session.execute(select(Incident).where(
                Incident.id == action.incident_id, Incident.agent_id == target_agent_id,
            ).with_for_update())).scalar_one_or_none()
            evidence = incident.detection_evidence if incident else None
            target = cmd.payload or {}
            process = (evidence or {}).get("process") or {}
            if (process_identity(process) and process_identity(process) == process_identity(target)
                    and process.get("exe_path") == target.get("exe_path")):
                incident.detection_evidence = {**evidence, "containment": {
                    "action_id": action.id, "pid": target["pid"], "process_start_time": target["process_start_time"],
                    "verified_at": now.isoformat(),
                }}
                if incident.status in {IncidentStatus.OPEN, IncidentStatus.INVESTIGATING}:
                    incident.status = IncidentStatus.CONTAINED

        # Update Agent state ONLY when agent successfully confirms
        if agent:
            if cmd.action in ("isolate", "auto_isolate"):
                agent.isolate()
                logger.info(f"Agent '{target_agent_id}' confirmed isolation -> status=ISOLATED, is_isolated=True")
            elif cmd.action == "unisolate":
                agent.unisolate()
                logger.info(f"Agent '{target_agent_id}' confirmed unisolation -> status=ACTIVE, is_isolated=False")
            elif cmd.action == "quarantine":
                agent.status = AgentStatus.QUARANTINE
                logger.info(f"Agent '{target_agent_id}' confirmed quarantine -> status=QUARANTINE")
    else:
        # Command failed on agent
        if action:
            action.status = "failed"
            await ActionAuditLogService(session).record_event(
                action_id=action.id, event="failed", actor="agent", reason=dto.error_message,
                metadata={
                    "command_id": cmd.id, "action_type": action.action_type, "incident_id": action.incident_id,
                    "target_pid": (cmd.payload or {}).get("pid"), "validation": payload.get("validation"),
                    "killed_pids": payload.get("killed_pids"), "result": "failed", "executed_at": dto.executed_at.isoformat(),
                },
            )
            logger.warning(f"ResponseAction '{action.id}' marked failed for command '{cmd.id}': {dto.error_message}")

    await session.flush()
    return {"status": "ack", "message": "Command ack recorded"}


async def _handle_auth_event(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    payload = data.get("payload")
    if not isinstance(payload, dict) or payload.get("agent_id", agent_id) != agent_id:
        return {"status": "error", "message": "Invalid authentication Agent"}
    now = datetime.now(timezone.utc)
    await session.execute(select(Agent.id).where(Agent.id == agent_id).with_for_update())
    raw = payload.get("events")
    raw_events = raw if isinstance(raw, list) else [payload]
    events = []
    seen = set()
    for item in raw_events:
        event = normalize_auth_event(item) if isinstance(item, dict) else None
        if event is None:
            continue
        session_ref = item.get("session_ref")
        if is_enrolled(agent_id) and isinstance(session_ref, str) and re.fullmatch(r"[0-9a-f]{64}", session_ref):
            event["session_ref"] = session_ref
        source_id = item.get("event_id") or event.get("request_id")
        identifier = (
            stable_id("auth_", agent_id, event["service"], source_id)
            if isinstance(source_id, str) and REQUEST_ID.fullmatch(source_id)
            else f"auth_{uuid.uuid4().hex}"
        )
        if identifier in seen:
            continue
        seen.add(identifier)
        stamp = event["timestamp"]
        if stamp is None or stamp > now + timedelta(seconds=30):
            stamp = now
            event["timestamp_source"] = "manager_receipt"
        events.append({**event, "evidence_id": identifier, "timestamp": stamp})
    existing = set()
    identities = sorted(seen)
    for start in range(0, len(identities), 1024):
        existing.update(await session.scalars(
            select(AuthEvent.id).where(AuthEvent.id.in_(identities[start:start + 1024]))
        ))
    fresh = []
    for event in events:
        identifier = event["evidence_id"]
        if identifier in existing:
            continue
        stamp = event["timestamp"]
        session.add(AuthEvent(
            id=identifier, agent_id=agent_id, service=event["service"], source_ip=event["source_ip"],
            username=event["username"], status=event["status"], count=event["count"], timestamp=stamp, created_at=now,
        ))
        properties = {
            key: value for key, value in event.items()
            if key in {"request_id", "request_method", "request_path", "http_status", "user_agent",
                       "payload_indicators", "timestamp_source", "auth_method", "session_ref",
                       "auth_result", "credential_match", "suspected_auth_bypass", "process_pid"} and value is not None
        }
        session.add(Event(
            id=identifier, agent_id=agent_id, event_type="AUTH_OBSERVATION",
            source="AGENT_AUTH", severity=IncidentSeverity.LOW, details=properties, created_at=now,
        ))
        if stamp >= now - timedelta(minutes=5):
            fresh.append(event)
    score = 0.0
    if fresh:
        await session.flush()
        record = await RiskAssessmentService(session).process_risk(
            agent_id=agent_id, data={"auth_events": fresh, "agent_id": agent_id},
            auth_history_before=now,
        )
        score = record.score
    # Only an application-reported auth bypass is a chain stage; plain failures (a hydra burst) are not,
    # and correlating after every batch is what stalled the socket during bursts.
    if fresh and any(event.get("suspected_auth_bypass") is True for event in fresh):
        await session.flush()
        await _correlate_web_chain(session, agent_id)
    logger.info("Recorded AUTH_EVENT for Agent %s (risk=%s)", agent_id, score)
    return {"status": "ack", "message": "Auth event processed", "score": score} if data.get("wait_ack", True) else None

async def _handle_yara_scan_alert(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    payload = data.get("payload", {})
    target_agent_id = payload.get("agent_id", agent_id)
    file_path = str(payload.get("file_path", ""))
    matched_rules = payload.get("matched_rules", [])
    now_dt = datetime.now(timezone.utc)

    evt_record = Event(
        id=f"evt_{uuid.uuid4().hex[:12]}",
        agent_id=target_agent_id,
        event_type="YARA_SCAN_ALERT",
        severity=IncidentSeverity.CRITICAL,
        source="AGENT_YARA",
        details=payload,
        processed=False,
        created_at=now_dt
    )
    event_repo = EventRepository(session)
    await event_repo.add(evt_record)

    inc_dto = IncidentCreate(
        id=f"inc_{uuid.uuid4().hex[:12]}",
        title=f"Malware Signature Alert: {', '.join(matched_rules)}",
        description=f"YARA rules {matched_rules} matched file '{file_path}' on agent '{target_agent_id}'. Details: {payload}",
        severity=IncidentSeverity.CRITICAL,
        agent_id=target_agent_id,
        risk_score=95.0,
        notes="Automated critical alert triggered by Agent YARA scanner."
    )
    inc_service = IncidentService(session)
    await inc_service.create_incident(inc_dto)

    risk_service = RiskAssessmentService(session)
    await risk_service.process_risk(
        agent_id=target_agent_id,
        data={"yara_matches": matched_rules, "agent_id": target_agent_id}
    )
    logger.warning(f"CRITICAL: YARA malware match on '{file_path}' for agent '{target_agent_id}'")
    if data.get("wait_ack", True):
        return {"status": "ack", "message": "YARA alert processed"}
    return None


async def _handle_web_access_log(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    payload = data.get("payload", {})
    if not isinstance(payload, dict) or payload.get("agent_id", agent_id) != agent_id:
        return None
    observation = http_fields(payload)
    if not observation.get("request_method") or not observation.get("request_path"):
        return None
    observation.update(app_observation(payload))
    src_ip = address(payload.get("src_ip") or payload.get("client_ip")) or "unknown"
    host = str(payload.get("host") or "")[:128]
    service = payload.get("service")
    service = service if service == "flask_web" else host or "web"
    now = datetime.now(timezone.utc)
    stamp = observed_time(payload.get("timestamp"))
    time_source = payload.get("timestamp_source")
    time_source = time_source if time_source in ("log", "application", "agent_receipt") else "log"
    if stamp is None or stamp > now + timedelta(seconds=30):
        stamp = now
        time_source = "manager_receipt"
    session_ref = payload.get("session_ref")
    if is_enrolled(agent_id) and isinstance(session_ref, str) and re.fullmatch(r"[0-9a-f]{64}", session_ref):
        observation["session_ref"] = session_ref
    request_id = observation.get("request_id")
    identifier = stable_id("wlog_", agent_id, request_id) if request_id else f"wlog_{uuid.uuid4().hex}"
    await session.execute(select(Agent.id).where(Agent.id == agent_id).with_for_update())
    if request_id and await session.get(WebAccessLog, identifier) is not None:
        return {"status": "ack", "message": "Web access log already recorded"} if data.get("wait_ack") else None
    web_repo = WebAccessLogRepository(session)
    await web_repo.add(WebAccessLog(
        id=identifier, agent_id=agent_id, src_ip=src_ip, host=host,
        method=observation["request_method"], path=observation["request_path"],
        user_agent=observation.get("user_agent"), status_code=observation.get("http_status", 0),
        raw_message=json.dumps({"source": "normalized_http", "service": service, **observation}),
        timestamp=stamp, created_at=now,
    ))
    normalized = {
        **observation, "evidence_id": identifier, "agent_id": agent_id, "src_ip": src_ip,
        "host": host, "service": service, "timestamp": stamp.isoformat(), "timestamp_source": time_source,
        "method": observation["request_method"], "path": observation["request_path"],
    }
    for match in rule_engine.evaluate_web_log(normalized):
        session.add(Event(
            id=f"evt_{uuid.uuid4().hex[:12]}", agent_id=agent_id, event_type="WEB_ATTACK_DETECTED",
            severity=IncidentSeverity(match.severity), source="NDR_WEB_LOG",
            details={**normalized, "rule_id": match.rule_id}, created_at=now,
        ))
    record = await RiskAssessmentService(session).process_risk(
        agent_id=agent_id, data={"agent_id": agent_id, "web_logs": [normalized]}, trusted_web=True,
    )
    await session.flush()
    if observation.get("app_event"):
        # Uploads and shell commands reported by the application are chain stages. Other requests only feed
        # inferred links, which the next process/socket message re-evaluates; correlating on each request of
        # a scanner burst blocked this socket long enough for the Agent's keepalive to drop it.
        await _correlate_web_chain(session, agent_id)
    logger.info("Recorded WEB_ACCESS_LOG for Agent %s (risk=%s)", agent_id, record.score)
    return {"status": "ack", "message": "Web access log processed", "score": record.score} if data.get("wait_ack", False) else None


async def _handle_package_inventory(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    """Host package inventory for vulnerability correlation. The Agent identity is the authenticated socket's,
    never a value inside the payload."""
    from app.services.vuln_intel import assessment, inventory
    payload = data.get("payload")
    try:
        result = await inventory.store(session, agent_id, payload)
    except inventory.InventoryError as exc:
        request_id = payload.get("request_id") if isinstance(payload, dict) else None
        await assessment.complete_request(session, agent_id, request_id if isinstance(request_id, str) else None,
                                          ok=False, error=f"Inventory không hợp lệ: {exc}")
        logger.warning("Rejected PACKAGE_INVENTORY from Agent %s: %s", agent_id, exc)
        return {"status": "error", "message": f"Invalid package inventory: {exc}"}
    # Assessed after the commit, off the socket: from the cache, or with a targeted sync when allowed.
    inventory.schedule_recorrelation(AsyncSessionLocal, agent_id, changed=result["changed"])
    logger.info("Recorded PACKAGE_INVENTORY for Agent %s (%s packages, %s%s)", agent_id, result["packages"],
                result["ecosystem"], f", errors: {result['errors']}" if result["errors"] else "")
    return {"status": "ack", **result} if data.get("wait_ack") else None


# ---- SYN flood (NET_WINDOW_STATS) -----------------------------------------
# Công tắc là luật ddos_syn_flood_ml trong detection_rules (mặc định TẮT). Cache
# cờ bật/tắt 10 giây để không truy vấn DB mỗi giây cho mỗi Agent.
_SYNFLOOD_RULE_CACHE = {"enabled": False, "checked_at": 0.0}
_SYNFLOOD_RULE_TTL = 10.0

# Quan sát (observability): khi luật bật, ghi log đặc trưng cửa sổ + xác suất mô
# hình + trạng thái FSM để có thể THEO DÕI trực tiếp lúc demo/điều tra (vì sao
# không tạo sự cố: do /proc không có tín hiệu SYN hay do mô hình chấm thấp).
# Throttle theo từng Agent: lúc có tín hiệu ghi dày (4s), lúc yên ghi thưa (60s);
# luôn ghi khi FSM đổi trạng thái hoặc có hành động. Tránh làm ồn log sản xuất.
_SYNFLOOD_LOG_STATE: Dict[str, float] = {}
_SYNFLOOD_LOG_ACTIVE_EVERY = 4.0
_SYNFLOOD_LOG_IDLE_EVERY = 60.0


async def _synflood_rule_enabled(session: AsyncSession) -> bool:
    import time as _time
    now = _time.monotonic()
    if now - _SYNFLOOD_RULE_CACHE["checked_at"] < _SYNFLOOD_RULE_TTL:
        return _SYNFLOOD_RULE_CACHE["enabled"]
    enabled = False
    try:
        from app.models.detection_rule import DetectionRule
        row = (await session.execute(
            select(DetectionRule.enabled).where(DetectionRule.rule_id == "ddos_syn_flood_ml")
        )).scalar_one_or_none()
        enabled = bool(row)
    except Exception:  # noqa: BLE001 — thiếu bảng/DB lỗi: coi như tắt, không chặn Manager
        enabled = False
    _SYNFLOOD_RULE_CACHE.update(enabled=enabled, checked_at=now)
    return enabled


async def _open_synflood_incident(agent_id: str, session: AsyncSession, features: dict,
                                  prob_attack: float, volume: float) -> None:
    """Tạo/nâng sự cố SYN flood qua dịch vụ sự cố hiện có.

    Chỉ gọi trên cạnh ENABLE_DEFENSE của FSM nên mỗi đợt tấn công chỉ mở một sự
    cố; create_from_risk còn khử trùng lặp theo fingerprint làm lớp an toàn thứ hai.
    Điểm 85 (CRITICAL, tấn công bảo mật) để bỏ qua làm mượt EMA.
    """
    behavior = {
        "classification": "ddos_syn_flood",
        "evidence_type": "network",
        "service": "Hệ thống",
        "direction": "inbound",
        "detector": "random_forest",
        "model_confidence": round(float(prob_attack), 4),
        "window_features": {k: round(float(v), 3) for k, v in features.items()},
        "syn_volume": round(float(volume), 2),
        "recommended_action": "syn_protect",
    }
    factors = {"ddos_syn_flood": f"Random Forest prob={prob_attack:.2f}",
               "_scores": {"ddos_syn_flood": 85.0}}
    await IncidentService(session).create_from_risk(agent_id, 85.0, factors, behavior=behavior)


async def _handle_net_window_stats(agent_id: str, data: dict, session: AsyncSession) -> Optional[dict]:
    """Nhận mẫu số liệu SYN (1s), ghép cửa sổ 3s/bước 1s, chạy mô hình + FSM.

    Chưa có mô hình -> chế độ chỉ ghi nhận (không tạo sự cố). Suy luận RF chạy
    trong thread để không chặn vòng lặp WebSocket của các Agent khác.
    """
    if not await _synflood_rule_enabled(session):
        return None  # công tắc TẮT -> hệ thống chạy y như cũ
    payload = data.get("payload", {})
    if not isinstance(payload, dict):
        return None
    from app.services.detection.synflood.detector import get_synflood_detector
    detector = get_synflood_detector()
    observed = detector.observe(agent_id, payload)
    if observed is None:
        return None
    features, volume, ts = observed
    if not detector.has_model:
        logger.debug("synflood record-only agent=%s volume=%.1f reason=%s",
                     agent_id, volume, detector.disabled_reason)
        return None
    label, prob = await asyncio.to_thread(detector.classify, features)
    outcome = detector.step_fsm(agent_id, label, prob, volume, ts)

    # Quan sát: log đặc trưng + xác suất + trạng thái FSM (throttle theo Agent).
    # Dòng này cho phép theo dõi trực tiếp lúc demo:
    #   docker compose logs -f manager | grep synflood
    # Nếu syn_recv_max=0 suốt lúc đang bắn -> tín hiệu KHÔNG tới ngăn xếp TCP của
    # máy nạn nhân (chưa chạy --syn-demo, hping3 sai interface/cổng đóng, rp_filter);
    # nếu syn_recv_max cao mà prob thấp -> lệch dữ liệu train/chạy, cần xem lại mô hình.
    import time as _time
    changed = outcome.action is not None or outcome.state != outcome.previous_state
    state_name = getattr(outcome.state, "value", str(outcome.state))
    active = (state_name != "NORMAL") or prob >= 0.2 or volume >= 10
    interval = _SYNFLOOD_LOG_ACTIVE_EVERY if active else _SYNFLOOD_LOG_IDLE_EVERY
    now_mono = _time.monotonic()
    if changed or (now_mono - _SYNFLOOD_LOG_STATE.get(agent_id, 0.0)) >= interval:
        _SYNFLOOD_LOG_STATE[agent_id] = now_mono
        logger.info(
            "synflood agent=%s state=%s prob=%.2f label=%d volume=%.0f | "
            "syn_recv_max=%.0f syncookies_rate=%.1f listen_drops_rate=%.1f reqq_drop_rate=%.1f%s",
            agent_id, state_name, prob, label, volume,
            features.get("syn_recv_max", 0.0), features.get("syncookies_sent_rate", 0.0),
            features.get("listen_drops_rate", 0.0), features.get("req_q_full_drop_rate", 0.0),
            (" | action=%s(%s)" % (outcome.action, outcome.reason)) if outcome.action else "",
        )

    if outcome.action == "ENABLE_DEFENSE":
        await _open_synflood_incident(agent_id, session, features, prob, volume)
    return None


MESSAGE_HANDLERS = {
    "PACKAGE_INVENTORY": _handle_package_inventory,
    "NET_WINDOW_STATS": _handle_net_window_stats,
    "HEARTBEAT": _handle_heartbeat,
    "PROCESS_LIST": _handle_process_list,
    "PROCESS_EVENT": _handle_process_event,
    "CONN_EVENT": _handle_conn_event,
    "BLOCKLIST_STATE": _handle_blocklist_state,
    "TELEMETRY_RISK": _handle_telemetry_risk,
    "FLOW_STATS": _handle_flow_stats,
    "FIM_ALERT": _handle_fim_alert,
    "COMMAND_ACK": _handle_command_ack,
    "AUTH_EVENT": _handle_auth_event,
    "YARA_SCAN_ALERT": _handle_yara_scan_alert,
    "WEB_ACCESS_LOG": _handle_web_access_log,
}


def connection_path(headers) -> str:
    """"lan" khi kết nối vào qua cổng TLS nội bộ của Nginx; "public" khi vào qua Cloudflare Tunnel; còn lại "other"
    (nối thẳng cổng 80 hoặc cổng của Manager). Chỉ khối TLS nội bộ của Nginx gắn được ``X-LARP-Path: lan``."""
    if (headers.get("x-larp-path") or "").strip().lower() == "lan":
        return "lan"
    if headers.get("cf-ray") or headers.get("cf-connecting-ip"):
        return "public"
    return "other"


async def agent_websocket_endpoint(websocket: WebSocket):
    """
    WebSocket endpoint for persistent bi-directional communications with agents.
    Receives JSON messages, dispatches to appropriate services, and returns responses or commands.
    """
    agent_id = websocket.query_params.get("agent_id", "unknown")
    enrolled = is_enrolled(agent_id)
    authenticated = enrolled and authenticate_agent(agent_id, websocket.headers.get("x-larp-agent-token"))
    if enrolled and not authenticated:
        await websocket.close(code=1008)
        return
    previous_socket = connection_manager.active_connections.get(agent_id)
    await connection_manager.connect(agent_id, websocket)
    if authenticated:
        connection_manager.authenticated_connections[agent_id] = websocket
    # Đường của kết nối này: đọc từ header do Nginx gắn (khối TLS nội bộ gắn X-LARP-Path: lan, khối cổng 80 xóa nó),
    # không tin lời Agent tự khai.
    conn_path = connection_path(websocket.headers)
    connection_manager.connection_paths[agent_id] = conn_path
    logger.info("Agent '%s' nối qua đường %s", agent_id, conn_path)
    if previous_socket is not None:
        try:
            await previous_socket.close(code=1008)
        except (RuntimeError, WebSocketDisconnect):
            logger.debug("Previous Agent socket already closed")
    # Nhiều Manager (LARP_SHARED_PRESENCE): ghi "Manager này đang giữ Agent" vào cơ sở dữ liệu. Tắt cờ: không làm gì.
    presence_agent_id, presence_epoch, presence_failed = agent_id, None, False
    if authenticated and presence.shared():
        try:
            presence_epoch = await presence.register(AsyncSessionLocal, agent_id, path=conn_path)
        except Exception:  # noqa: BLE001 — không ghi được thì không nhận kết nối: Agent sẽ tự nối lại
            logger.exception("Không ghi được agent_presence cho Agent '%s' — đóng kết nối", agent_id)
            presence_failed = True

    try:
        if presence_failed:
            await websocket.close(code=1013)
            return
        while True:
            raw_text = await websocket.receive_text()
            if connection_manager.active_connections.get(agent_id, websocket) is not websocket:
                break
            if len(raw_text) > 2_000_000 and raw_text.lstrip().startswith('{"type": "NETWORK_'):
                await websocket.close(code=1009)
                break
            try:
                data = json.loads(raw_text)
            except json.JSONDecodeError:
                await websocket.send_json({"error": "Invalid JSON format"})
                continue
            if not isinstance(data, dict) or not isinstance(data.get("payload", {}), dict):
                await websocket.send_json({"error": "Invalid message envelope"})
                continue
            payload = data.get("payload", {})
            claims = [claim for claim in (payload.get("agent_id"), data.get("agent_id")) if claim is not None]
            if any(not isinstance(claim, str) or (authenticated and claim != agent_id)
                   or (agent_id != "unknown" and claim != agent_id)
                   or (not authenticated and is_enrolled(claim)) for claim in claims):
                await websocket.close(code=1008)
                break
            msg_type = str(data.get("type", "")).upper()
            network_message = msg_type in {"NETWORK_SNAPSHOT", "NETWORK_ACK", "NETWORK_TRANSACTION"}
            if network_message and (not authenticated or connection_manager.authenticated_connections.get(agent_id) is not websocket):
                await websocket.close(code=1008)
                break

            response_payload = None
            committed = False
            superseded = False
            dashboard_events = []
            new_incident_ids = []
            incident_alerts = []
            async with AsyncSessionLocal() as session:
                context = getattr(session, "info", None)
                if not isinstance(context, dict):
                    context = {}
                context["defer_incident_events"] = True
                try:
                    if msg_type == "NETWORK_SNAPSHOT":
                        await network_service.store_snapshot(session, agent_id, payload)
                    elif msg_type == "NETWORK_ACK":
                        await network_service.acknowledge(session, agent_id, payload)
                    elif msg_type == "NETWORK_TRANSACTION":
                        await network_service.record_transaction(session, agent_id, payload.get("transaction", {}))
                    elif (msg_type == "HEARTBEAT" and presence_epoch is not None
                          and not await presence.owns(session, agent_id, presence_epoch)):
                        # Agent đã nối sang Manager khác (hoặc dòng presence không còn là của kết nối này): đây là
                        # kết nối cũ. Không xử lý, không lấy lệnh PENDING, không gửi gì — đóng nó.
                        superseded = True
                    elif msg_type == "HEARTBEAT":
                        response_payload, heartbeat_id = await _handle_heartbeat(agent_id, data, session)
                        if heartbeat_id != agent_id:
                            connection_manager.disconnect(agent_id)
                            agent_id = heartbeat_id
                            connection_manager.active_connections[agent_id] = websocket
                        if authenticated and response_payload.get("message") != "Agent decommissioned":
                            response_payload["network_command"] = await network_service.pull_network_command(
                                session, agent_id, reported_safety=payload.get("firewall_safety_version")
                            )
                    elif handler := MESSAGE_HANDLERS.get(msg_type):
                        response_payload = await handler(agent_id, data, session)
                    else:
                        response_payload = {"error": f"Unknown message type '{msg_type}'"}
                    await session.commit()
                    committed = True
                    dashboard_events = context.get("dashboard_events", [])
                    new_incident_ids = context.get("new_incident_ids", [])
                    incident_alerts = context.get("incident_alerts", [])
                except (ValidationError, ValueError) as error:
                    await session.rollback()
                    logger.warning("Invalid %s for Agent '%s': %s", msg_type, agent_id, type(error).__name__)
                    if not network_message:
                        response_payload = {"error": "Validation error"}
                except Exception:
                    await session.rollback()
                    logger.exception("Failed to process %s for Agent '%s'", msg_type, agent_id)
                    if not network_message:
                        response_payload = {"error": "Message processing failed"}

            if superseded:
                logger.warning("Agent '%s': kết nối này không còn là kết nối hiện hành (đã nối sang Manager khác) — đóng",
                               agent_id)
                await websocket.close(code=1012)
                break
            if response_payload:
                await websocket.send_json(response_payload)
            if committed:
                for incident_id in set(new_incident_ids):
                    asyncio.create_task(_run_ai_triage(incident_id))
                for alert in incident_alerts:
                    asyncio.create_task(NotificationService().send_alert(alert))
                for event in dashboard_events:
                    await dashboard_manager.broadcast(event)
                if msg_type in {"TELEMETRY_RISK", "PROCESS_LIST", "COMMAND_ACK", "AUTH_EVENT"}:
                    sample = payload.get("activity_sample")
                    version = sample.get("captured_at") if isinstance(sample, dict) else payload.get("timestamp")
                    await dashboard_manager.broadcast({
                        "type": "ACTIVITY_UPDATED", "agent_id": agent_id, "stream": msg_type, "version": version,
                    })
    except (WebSocketDisconnect, RuntimeError):
        logger.info("Agent '%s' disconnected from WebSocket.", agent_id)
    finally:
        if connection_manager.active_connections.get(agent_id) is websocket:
            connection_manager.disconnect(agent_id)
            connection_manager.connection_paths.pop(agent_id, None)
        if connection_manager.authenticated_connections.get(agent_id) is websocket:
            connection_manager.authenticated_connections.pop(agent_id, None)
        if presence_epoch is not None:   # chỉ xóa dòng presence nếu nó vẫn là của chính kết nối này
            # Chạy trong một task riêng và che chắn: nếu chính endpoint này đang bị hủy (Manager tắt), thao tác cơ sở
            # dữ liệu vẫn chạy trọn và trả kết nối về pool, không bị cắt ngang giữa chừng.
            cleanup = asyncio.ensure_future(presence.unregister(AsyncSessionLocal, presence_agent_id, presence_epoch))
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError:
                pass
        # Xóa cửa sổ + FSM SYN flood của Agent này (giữ theo agent_id, dọn khi ngắt).
        try:
            from app.services.detection.synflood.detector import get_synflood_detector
            get_synflood_detector().forget(agent_id)
            _SYNFLOOD_LOG_STATE.pop(agent_id, None)
        except Exception:  # noqa: BLE001 — dọn dẹp không được chặn luồng ngắt kết nối
            pass
