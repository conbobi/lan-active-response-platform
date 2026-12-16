import inspect
import logging
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Any, Optional, Tuple
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.command import Command
from app.models.agent import Agent
from app.models.agent_activity import AgentActivity
from app.models.flow import Flow
from app.models.incident import Incident
from app.schemas.enums import IncidentStatus
from app.services.agent.activity import process_identity, process_observation
from app.repositories.process_info_repository import ProcessInfoRepository

logger = logging.getLogger(__name__)


class ProcessTreeService:
    """
    Process Tree & Root Cause Analysis Service.
    Constructs parent-child process hierarchies from snapshot telemetry,
    traces suspicious process lineage, and issues process termination commands.
    """

    def __init__(self, session: AsyncSession):
        self.session = session
        self.process_repo = ProcessInfoRepository(session)

    async def _correlated_threat_map(
        self, agent_id: str
    ) -> Tuple[Dict[Any, Dict[str, Any]], int]:
        """Collect (pid, start_time) & pid-level threat markers from open Incidents and suspicious Flows."""
        by_identity: Dict[Any, Dict[str, Any]] = {}
        by_pid: Dict[int, Dict[str, Any]] = {}
        open_statuses = [IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, IncidentStatus.CONTAINED]

        def register(pid_val: Any, start_val: Any, info: Dict[str, Any]) -> None:
            if pid_val is None:
                return
            try:
                pid_int = int(pid_val)
            except (TypeError, ValueError):
                return
            ident = process_identity({"pid": pid_int, "process_start_time": start_val})
            if ident is not None and ident not in by_identity:
                by_identity[ident] = info
            elif pid_int not in by_pid and start_val is None:
                by_pid[pid_int] = info

        try:
            res = await self.session.execute(
                select(Incident.id, Incident.notes, Incident.detection_evidence)
                .where(Incident.agent_id == agent_id, Incident.status.in_(open_statuses))
                .order_by(Incident.updated_at.desc())
                .limit(20)
            )
            inc_rows = list(res.all())
        except Exception:
            return {"by_identity": by_identity, "by_pid": by_pid}, 0
        if inspect.iscoroutine(inc_rows):
            inc_rows.close()
            return {"by_identity": by_identity, "by_pid": by_pid}, 0

        for incident_id, _notes, evidence in inc_rows:
            ev = evidence or {}
            chain = ev.get("chain") or {}
            if isinstance(chain, dict) and chain:
                anchor_pid = (chain.get("anchor") or {}).get("pid")
                for net in chain.get("network") or []:
                    if isinstance(net, dict) and net.get("pid") is not None:
                        register(
                            net.get("pid"),
                            net.get("process_start_time"),
                            {
                                "reason": f"Kết nối ra ngoài / shell gắn socket ({net.get('dst') or 'outbound'}) trong chuỗi tấn công web",
                                "chain_incident_id": incident_id,
                                "chain_digest": ev.get("chain_digest"),
                                "threat_source": "web_compromise_chain",
                            },
                        )
                for node in chain.get("process_tree") or []:
                    if not isinstance(node, dict) or node.get("pid") is None:
                        continue
                    if anchor_pid is not None and node.get("pid") == anchor_pid:
                        continue
                    register(
                        node.get("pid"),
                        node.get("process_start_time"),
                        {
                            "reason": "Tiến trình con sinh ra trong chuỗi khai thác web",
                            "chain_incident_id": incident_id,
                            "chain_digest": ev.get("chain_digest"),
                            "threat_source": "web_compromise_chain",
                        },
                    )
            proc_ev = ev.get("process")
            if isinstance(proc_ev, dict) and proc_ev.get("pid") is not None:
                register(
                    proc_ev.get("pid"),
                    proc_ev.get("process_start_time"),
                    {
                        "reason": f"Khớp rule phát hiện ({ev.get('rule_id') or 'detection'})",
                        "chain_incident_id": incident_id,
                        "threat_source": "incident_rule",
                    },
                )
            net_ev = ev.get("network")
            if isinstance(net_ev, dict) and net_ev.get("pid") is not None:
                register(
                    net_ev.get("pid"),
                    net_ev.get("process_start_time"),
                    {
                        "reason": "Hoạt động mạng đáng ngờ gắn với tiến trình trong sự cố",
                        "chain_incident_id": incident_id,
                        "threat_source": "incident_network",
                    },
                )

        since = datetime.now(timezone.utc) - timedelta(minutes=30)
        try:
            f_res = await self.session.execute(
                select(Flow.pid, Flow.socket_evidence, Flow.dst_ip, Flow.dst_port)
                .where(Flow.agent_id == agent_id, Flow.pid.isnot(None), Flow.start_time >= since)
                .order_by(Flow.start_time.desc())
                .limit(100)
            )
            flow_rows = list(f_res.all())
        except Exception:
            flow_rows = []
        if inspect.iscoroutine(flow_rows):
            flow_rows.close()
            flow_rows = []
        for f_pid, sock_ev, dst_ip, dst_port in flow_rows:
            if not isinstance(sock_ev, dict):
                continue
            if sock_ev.get("is_suspicious") or sock_ev.get("socket_stdio"):
                register(
                    f_pid,
                    sock_ev.get("process_start_time"),
                    {
                        "reason": f"Socket stdio/outbound đáng ngờ tới {dst_ip}:{dst_port}",
                        "threat_source": "socket_telemetry",
                    },
                )

        return {"by_identity": by_identity, "by_pid": by_pid}, len(inc_rows)

    @staticmethod
    def _match_threat(proc: Any, threat_map: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not threat_map:
            return None
        proc_dict = (
            proc
            if isinstance(proc, dict)
            else {"pid": getattr(proc, "pid", None), "process_start_time": getattr(proc, "process_start_time", None)}
        )
        ident = process_identity(proc_dict)
        if ident is not None and ident in threat_map.get("by_identity", {}):
            return threat_map["by_identity"][ident]
        pid = proc_dict.get("pid")
        if pid is not None and int(pid) in threat_map.get("by_pid", {}):
            return threat_map["by_pid"][int(pid)]
        return None

    async def build_tree(
        self, agent_id: str, processes=None, threat_map: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        Fetch latest process telemetry for an agent and format process hierarchy into a structured JSON tree.
        Natural roots = processes with parent_pid not in snapshot, parent_pid = 0/None, or parent_pid = pid (self-loop).
        """
        if processes is None:
            processes = await self.process_repo.get_by_agent(agent_id, limit=500)
        if not processes:
            return {"agent_id": agent_id, "total_processes": 0, "root_count": 0, "tree": []}
        if threat_map is None:
            threat_map, _ = await self._correlated_threat_map(agent_id)

        # Map pid -> process
        pid_map = {p.pid: p for p in processes}

        # Find natural roots
        roots = []
        for p in processes:
            ppid = p.parent_pid
            is_root = (
                ppid is None or
                ppid == 0 or
                ppid == p.pid or
                ppid not in pid_map
            )
            if is_root:
                roots.append(p)

        # Fallback if no root found
        if not roots and processes:
            roots = [min(processes, key=lambda x: x.pid)]

        # Build children map
        children_map = {}
        for p in processes:
            ppid = p.parent_pid
            if ppid is None or ppid == p.pid or ppid not in pid_map:
                continue
            children_map.setdefault(ppid, []).append(p)

        # Recursive build node with branch path cycle detection
        def build_node(proc, depth=0, path=None):
            if path is None:
                path = set()
            threat_info = self._match_threat(proc, threat_map)
            if depth > 50 or proc.pid in path:
                return self._proc_to_dict(proc, [], threat_info=threat_info)
            current_path = path | {proc.pid}
            children = children_map.get(proc.pid, [])
            return self._proc_to_dict(
                proc,
                [build_node(c, depth + 1, current_path) for c in children if c.pid not in current_path],
                threat_info=threat_info,
            )

        tree = [build_node(r) for r in roots]

        return {
            "agent_id": agent_id,
            "total_processes": len(processes),
            "root_count": len(tree),
            "tree": tree,
        }

    def _proc_to_dict(self, proc, children: list, threat_info: Optional[Dict[str, Any]] = None) -> dict:
        base_susp = (
            proc.is_suspicious_process()
            if hasattr(proc, "is_suspicious_process")
            else bool(getattr(proc, "is_suspicious", False))
        )
        is_susp = bool(base_susp or threat_info is not None)
        node = {
            "pid": proc.pid,
            "parent_pid": proc.parent_pid,
            "process_start_time": getattr(proc, "process_start_time", None),
            "name": proc.name,
            "exe": proc.exe or getattr(proc, "exe_path", "") or "",
            "cmdline": proc.cmdline or "",
            "cpu_percent": float(proc.cpu_percent or 0),
            "memory_percent": float(proc.memory_percent or 0),
            "hash": proc.hash,
            "is_suspicious": is_susp,
            "created_at": proc.created_at.isoformat() if proc.created_at else None,
            "children": children,
        }
        if threat_info:
            node["reason"] = threat_info.get("reason")
            if threat_info.get("chain_incident_id"):
                node["chain_incident_id"] = threat_info["chain_incident_id"]
            if threat_info.get("threat_source"):
                node["threat_source"] = threat_info["threat_source"]
        return node

    async def find_suspicious_process(
        self, agent_id: str, processes=None, threat_map: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """
        Identify suspicious processes for an agent and trace their parent execution chain.
        """
        if processes is None:
            processes = await self.process_repo.get_by_agent(agent_id, limit=500)
        if threat_map is None:
            threat_map, _ = await self._correlated_threat_map(agent_id)
        proc_map = {p.pid: p for p in processes}

        suspicious_list = []
        for p in processes:
            threat_info = self._match_threat(p, threat_map)
            if p.is_suspicious_process() or threat_info is not None:
                # Trace parent chain
                chain = []
                curr_ppid = p.parent_pid
                depth = 0
                while curr_ppid and curr_ppid in proc_map and depth < 10:
                    parent_proc = proc_map[curr_ppid]
                    chain.append({
                        "pid": parent_proc.pid,
                        "name": parent_proc.name,
                        "exe": parent_proc.exe or parent_proc.exe_path or ""
                    })
                    curr_ppid = parent_proc.parent_pid
                    depth += 1

                reason = (threat_info or {}).get("reason") or "Suspicious binary pattern / cmdline flagged"
                if p.exe and ("/tmp/" in p.exe or "/dev/shm" in p.exe):
                    reason = "Process executing from temporary directory (/tmp or /dev/shm)"

                entry = {
                    "pid": p.pid,
                    "parent_pid": p.parent_pid,
                    "process_start_time": p.process_start_time,
                    "name": p.name,
                    "exe": p.exe or p.exe_path or "",
                    "path": p.exe or p.exe_path or "",
                    "cmdline": p.cmdline,
                    "cpu_percent": p.cpu_percent,
                    "memory_percent": p.memory_percent,
                    "hash": p.hash,
                    "reason": reason,
                    "parent_chain": chain
                }
                if threat_info and threat_info.get("chain_incident_id"):
                    entry["chain_incident_id"] = threat_info["chain_incident_id"]
                if threat_info and threat_info.get("chain_digest"):
                    entry["chain_digest"] = threat_info["chain_digest"]
                suspicious_list.append(entry)

        return suspicious_list

    async def _link_web_chains(self, agent_id, flagged):
        # After reparenting, the live PPID no longer leads back to the web service.
        # Link to the recorded tree without inserting exited PIDs into the live tree.
        pending = {key: p for p in flagged if (key := process_identity(p))}
        if not pending:
            return
        rows = await self.session.execute(select(Incident.id, Incident.detection_evidence).where(
            Incident.agent_id == agent_id,
            Incident.notes == "risk_source:web_compromise_chain",
            Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, IncidentStatus.CONTAINED]),
        ).order_by(Incident.updated_at.desc()).limit(20))
        for incident_id, evidence in rows:
            chain = (evidence or {}).get("chain") or {}
            for node in chain.get("process_tree") or []:
                if not isinstance(node, dict):
                    continue
                match = pending.pop(process_identity(node), None)
                if match:
                    match["chain_incident_id"] = incident_id
                    match["chain_digest"] = evidence.get("chain_digest")
            if not pending:
                break

    async def snapshot(self, agent_id):
        row = (await self.session.execute(select(Agent, AgentActivity).outerjoin(AgentActivity).where(
            Agent.id == agent_id,
        ))).one_or_none()
        agent, activity = row if row else (None, None)
        sample = activity.samples.get("process", {}) if activity else {}
        observation = process_observation(agent, sample, datetime.now(timezone.utc))
        processes = await self.process_repo.get_by_agent(agent_id, limit=500)
        threat_map, open_incident_count = await self._correlated_threat_map(agent_id)
        tree = await self.build_tree(agent_id, processes, threat_map=threat_map)
        flagged = []
        if observation["status"] == "running":
            identities = sample.get("processes", {})
            live_processes = [proc for proc in processes if proc.process_start_time is not None
                              and identities.get(str(proc.pid)) == proc.process_start_time]
            flagged = await self.find_suspicious_process(agent_id, live_processes, threat_map=threat_map)
            await self._link_web_chains(agent_id, flagged)
        return {**tree, "observation": observation, "flagged_processes": flagged, "open_incident_count": open_incident_count}

    async def queue_termination(self, agent_id: str, params: dict, tree: bool = False) -> Command:
        from app.services.response.response_action_service import ResponseActionService

        action = await ResponseActionService(self.session).create_and_apply_action(
            agent_id=agent_id, action_type="kill_process_tree" if tree else "kill_process",
            action_params=params, actor="analyst",
        )
        return await self.session.get(Command, action.action_params["command_id"])
