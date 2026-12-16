"""Regression tests verifying ProcessTreeService correlates Incident chains and suspicious Flows."""
from datetime import datetime, timezone

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models.agent import Agent
from app.models.agent_activity import AgentActivity
from app.models.base import Base
from app.models.flow import Flow
from app.models.incident import Incident, IncidentSeverity, IncidentStatus
from app.models.process_info import ProcessInfo
from app.services.process.process_tree_service import ProcessTreeService


@pytest.mark.asyncio
async def test_process_tree_flags_correlated_shell_from_incident_and_flow(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'ptree.db'}")
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    now = datetime.now(timezone.utc)
    async with factory.begin() as db:
        db.add(Agent(
            id="ag-1", hostname="victim", ip_address="192.168.0.135",
            mac_address="00:11:22:33:44:55", last_seen=now,
        ))
        await db.flush()
        db.add(
            AgentActivity(
                agent_id="ag-1",
                samples={
                    "process": {
                        "version": 1,
                        "captured_at": now.isoformat(),
                        "received_at": now.isoformat(),
                        "complete": True,
                        "processes": {"100": 1000.0, "200": 1005.0, "300": 1010.0},
                    }
                },
            )
        )
        # Flask parent + sh + bash (none statically flagged by name/path)
        db.add_all([
            ProcessInfo(
                id="p-100", agent_id="ag-1", pid=100, parent_pid=1, process_start_time=1000.0,
                name="python3", exe="/usr/bin/python3", cmdline="python3 app.py", is_suspicious=False,
            ),
            ProcessInfo(
                id="p-200", agent_id="ag-1", pid=200, parent_pid=100, process_start_time=1005.0,
                name="sh", exe="/bin/sh", cmdline="sh -c ping -c 1 127.0.0.1", is_suspicious=False,
            ),
            ProcessInfo(
                id="p-300", agent_id="ag-1", pid=300, parent_pid=200, process_start_time=1010.0,
                name="bash", exe="/bin/bash", cmdline="bash", is_suspicious=False,
            ),
        ])
        db.add(
            Incident(
                id="inc-chain-1",
                agent_id="ag-1",
                title="Web Application Compromise",
                severity=IncidentSeverity.CRITICAL,
                status=IncidentStatus.OPEN,
                risk_score=95.0,
                notes="risk_source:web_compromise_chain",
                detection_evidence={
                    "rule_id": "web_compromise_chain",
                    "chain": {
                        "anchor": {"pid": 100, "process_start_time": 1000.0},
                        "process_tree": [
                            {"pid": 100, "process_start_time": 1000.0, "name": "python3"},
                            {"pid": 200, "process_start_time": 1005.0, "name": "sh"},
                            {"pid": 300, "process_start_time": 1010.0, "name": "bash"},
                        ],
                        "network": [
                            {"pid": 300, "process_start_time": 1010.0, "dst": "192.168.0.1:4444", "socket_stdio": True}
                        ],
                    },
                },
            )
        )
        db.add(
            Flow(
                id="fl-1",
                agent_id="ag-1",
                src_ip="192.168.0.135",
                dst_ip="192.168.0.1",
                src_port=48761,
                dst_port=4444,
                protocol="TCP",
                start_time=now,
                pid=300,
                process_name="bash",
                socket_evidence={"is_suspicious": True, "socket_stdio": True, "process_start_time": 1010.0},
            )
        )

    async with factory() as db:
        snap = await ProcessTreeService(db).snapshot("ag-1")
        assert snap["open_incident_count"] == 1
        flagged_pids = {p["pid"]: p for p in snap["flagged_processes"]}
        assert 300 in flagged_pids
        assert 200 in flagged_pids
        assert 100 not in flagged_pids  # anchor web service stays parent, not falsely flagged
        assert flagged_pids[300]["chain_incident_id"] == "inc-chain-1"

        # Verify tree nodes themselves carry is_suspicious=True for Threat Mode
        nodes_by_pid = {}

        def walk(nodes):
            for n in nodes:
                nodes_by_pid[n["pid"]] = n
                walk(n.get("children") or [])

        walk(snap["tree"])
        assert nodes_by_pid[300]["is_suspicious"] is True
        assert nodes_by_pid[200]["is_suspicious"] is True
        assert nodes_by_pid[100]["is_suspicious"] is False

    await engine.dispose()

