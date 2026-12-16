"""Correlation rule: multi-stage web application compromise (web_compromise_chain).

Joins evidence that each collector records on its own into one explained attack chain:

    authentication bypass → suspicious upload → command injection → web process spawns a shell or
    interpreter → the uploaded file is executed → outbound connection from that process tree,
    amplified by execution with UID 0.

Every condition lists the evidence IDs it rests on, how it was established (OBSERVED: one telemetry
record shows it; CORRELATED: records from different sources joined by a key such as child PID +
spawn time, session hash or PID + start time), its weight and contribution. Conditions without
evidence are reported as NOT_OBSERVED with the reason. Score and severity are computed here,
deterministically; no model output is read. One incident is kept per web service process instance
(fingerprint), updated as stages arrive instead of opening new incidents.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import posixpath
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import or_, select

from app.core.agent_health import as_utc
from app.models.auth_event import AuthEvent
from app.models.event import Event
from app.models.flow import Flow
from app.models.incident import Incident
from app.models.incident_note import IncidentNote
from app.models.process_instance import ProcessInstance
from app.models.web_access_log import WebAccessLog
from app.schemas.enums import IncidentSeverity, IncidentStatus
from app.services.detection.behavior_evidence import stable_id

logger = logging.getLogger("larp.detection.web_compromise")

RULE_ID = "web_compromise_chain"
RULE_VERSION = "chain:1"
WINDOW = timedelta(minutes=int(os.getenv("WEB_CHAIN_WINDOW_MINUTES", "60")))
UPLOAD_HISTORY_WINDOW = timedelta(hours=int(os.getenv("WEB_CHAIN_UPLOAD_HISTORY_HOURS", "24")))
INCIDENT_REUSE = timedelta(hours=24)
# A long-running web service can be exploited many times. Activity of one web PID more than this far
# apart is a new episode (a new incident), not an update of an hours-old one.
EPISODE_GAP = float(os.getenv("WEB_CHAIN_EPISODE_GAP_SECONDS", "600"))

SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "busybox"}
INTERPRETERS = {"python", "python2", "python3", "perl", "php", "ruby", "node", "nodejs", "lua", "java", "pwsh"}
WEB_SERVICE = re.compile(
    r"(?:^|/)(?:nginx|apache2|httpd|lighttpd|caddy|gunicorn|uwsgi|php-fpm[\d.]*)\b|flask|vulnerable_web/app\.py|"
    r"\bmanage\.py\s+runserver\b|\buvicorn\b", re.I)
SHELL_CHAIN = re.compile(r"[;|&`]|\$\(")
TEMP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/")

# Weights: how much each verified condition contributes to the chain score (capped at 100).
WEIGHTS = {
    "auth_bypass": 20,
    "suspicious_upload": 10,
    "command_injection": 20,
    "web_spawned_shell": 25,
    "uploaded_file_execution": 25,
    "outbound_connection": 30,
    "privileged_execution": 15,
}
LABELS = {
    "auth_bypass": "Vượt xác thực (Authentication Bypass)",
    "suspicious_upload": "Upload file đáng ngờ",
    "command_injection": "Command Injection",
    "web_spawned_shell": "Web process sinh shell/interpreter bất thường",
    "uploaded_file_execution": "Thực thi file vừa upload",
    "outbound_connection": "Kết nối ra ngoài từ cây tiến trình (reverse shell/C2)",
    "privileged_execution": "Thực thi với quyền root (UID 0)",
}
STAGES = ("auth_bypass", "suspicious_upload", "command_injection", "web_spawned_shell",
          "uploaded_file_execution", "outbound_connection")
EXECUTION = ("web_spawned_shell", "uploaded_file_execution")
SEVERITY_RANK = {IncidentSeverity.LOW: 1, IncidentSeverity.MEDIUM: 2, IncidentSeverity.HIGH: 3, IncidentSeverity.CRITICAL: 4}


def _base(path: str) -> str:
    return posixpath.basename((path or "").split()[0]) if path else ""


def _proc_kind(inst: ProcessInstance) -> Optional[str]:
    names = {(inst.name or "").lower(), _base(inst.exe).lower()}
    stripped = {n.rstrip("0123456789.") for n in names}
    if names & SHELLS or stripped & SHELLS:
        return "shell"
    if names & INTERPRETERS or stripped & INTERPRETERS:
        return "interpreter"
    return None


def _ts(value) -> Optional[float]:
    if isinstance(value, datetime):
        return as_utc(value).timestamp()
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return as_utc(datetime.fromisoformat(value.replace("Z", "+00:00"))).timestamp()
        except ValueError:
            return None
    return None


def _iso(value: Optional[float]) -> Optional[str]:
    return datetime.fromtimestamp(value, timezone.utc).isoformat() if value else None


def _proc(inst: ProcessInstance) -> Dict[str, Any]:
    return {"id": inst.id, "pid": inst.pid, "parent_pid": inst.parent_pid, "name": inst.name, "exe": inst.exe,
            "cmdline": (inst.cmdline or "")[:512], "euid": inst.euid, "uid": inst.uid,
            "process_start_time": inst.process_start_time, "started_at": _iso(inst.process_start_time),
            "exited_at": as_utc(inst.exited_at).isoformat() if inst.exited_at else None,
            "sources": inst.sources or [], "partial": inst.partial}


@dataclass
class Condition:
    id: str
    status: str = "NOT_OBSERVED"
    evidence_ids: List[str] = field(default_factory=list)
    observed_at: Optional[float] = None
    detail: str = ""
    link: Optional[str] = None
    data: Dict[str, Any] = field(default_factory=dict)

    @property
    def matched(self) -> bool:
        return self.status in ("OBSERVED", "CORRELATED")

    def hit(self, status: str, evidence_id: Optional[str], at: Optional[float], detail: str, link=None, **data):
        # OBSERVED beats CORRELATED; earliest timestamp kept.
        if not self.matched or (self.status == "CORRELATED" and status == "OBSERVED"):
            self.status, self.detail, self.link = status, detail, link
            self.data.update(data)
        if evidence_id and evidence_id not in self.evidence_ids:
            self.evidence_ids.append(evidence_id)
        if at and (self.observed_at is None or at < self.observed_at):
            self.observed_at = at


@dataclass
class Chain:
    anchor: Optional[ProcessInstance]
    anchor_pid: Optional[int]
    conditions: Dict[str, Condition] = field(default_factory=lambda: {k: Condition(k) for k in WEIGHTS})
    processes: Dict[str, ProcessInstance] = field(default_factory=dict)
    network: List[Dict[str, Any]] = field(default_factory=list)
    source_ips: List[str] = field(default_factory=list)
    request_ids: List[str] = field(default_factory=list)
    inferred_requests: List[Dict[str, Any]] = field(default_factory=list)
    first_at: Optional[float] = None        # earliest member activity (process start or request time)
    last_at: Optional[float] = None
    exec_start: Optional[float] = None      # first web-spawned shell/interpreter of this episode

    def covers(self, at: Optional[float]) -> bool:
        return (at is None or self.first_at is None
                or self.first_at - EPISODE_GAP <= at <= self.last_at + EPISODE_GAP)

    def extend(self, at: Optional[float], execution: bool = False):
        if at is None:
            return
        self.first_at = at if self.first_at is None else min(self.first_at, at)
        self.last_at = at if self.last_at is None else max(self.last_at, at)
        if execution:
            self.exec_start = at if self.exec_start is None else min(self.exec_start, at)


class Evidence:
    """Everything recorded for one Agent inside the correlation window."""

    def __init__(self, now: datetime):
        self.now = now
        self.uploads: List[Dict[str, Any]] = []
        self.prior_uploads: List[Dict[str, Any]] = []
        self.commands: List[Dict[str, Any]] = []
        self.bypasses: List[Dict[str, Any]] = []
        self.web_pids: Dict[int, float] = {}
        self.instances: List[ProcessInstance] = []
        self.flows: List[Flow] = []
        self.http: List[WebAccessLog] = []
        self.has_process_history = False
        self.by_parent: Optional[Dict[Any, List[ProcessInstance]]] = None


async def load(session, agent_id: str, now: datetime) -> Evidence:
    ev = Evidence(now)
    since = now - WINDOW
    upload_since = now - UPLOAD_HISTORY_WINDOW
    logs = (await session.scalars(select(WebAccessLog).where(
        WebAccessLog.agent_id == agent_id, WebAccessLog.timestamp >= since,
        WebAccessLog.raw_message.contains('"app_event"') | WebAccessLog.raw_message.contains('"process_pid"'),
    ).order_by(WebAccessLog.timestamp))).all()
    for log in logs:
        try:
            raw = json.loads(log.raw_message or "{}")
        except ValueError:
            continue
        at = _ts(log.timestamp)
        if type(raw.get("process_pid")) is int:
            ev.web_pids.setdefault(raw["process_pid"], at)
        event = raw.get("app_event") or {}
        base = {"evidence_id": log.id, "request_id": raw.get("request_id"), "source_ip": log.src_ip,
                "session_ref": raw.get("session_ref"), "at": at, "web_pid": raw.get("process_pid"),
                "http_status": log.status_code, "path": log.path}
        if event.get("type") == "file_upload" and event.get("stored"):
            ev.uploads.append({**base, **event})
        elif event.get("type") == "shell_command":
            ev.commands.append({**base, **event})
    if upload_since < since:
        older_uploads = (await session.scalars(select(WebAccessLog).where(
            WebAccessLog.agent_id == agent_id,
            WebAccessLog.timestamp >= upload_since,
            WebAccessLog.timestamp < since,
            WebAccessLog.raw_message.contains('"file_upload"'),
        ).order_by(WebAccessLog.timestamp.desc()).limit(200))).all()
        for log in older_uploads:
            try:
                raw = json.loads(log.raw_message or "{}")
            except ValueError:
                continue
            event = raw.get("app_event") or {}
            if event.get("type") == "file_upload" and event.get("stored"):
                ev.prior_uploads.append({
                    "evidence_id": log.id, "request_id": raw.get("request_id"), "source_ip": log.src_ip,
                    "session_ref": raw.get("session_ref"), "at": _ts(log.timestamp),
                    "web_pid": raw.get("process_pid"), "http_status": log.status_code, "path": log.path,
                    **event,
                })
    auth_rows = (await session.scalars(select(Event).where(
        Event.agent_id == agent_id, Event.event_type == "AUTH_OBSERVATION", Event.created_at >= since,
    ))).all()
    for row in auth_rows:
        details = row.details or {}
        if type(details.get("process_pid")) is int:
            ev.web_pids.setdefault(details["process_pid"], _ts(row.created_at))
        if details.get("suspected_auth_bypass") is True:
            auth = await session.get(AuthEvent, row.id)
            ev.bypasses.append({"evidence_id": row.id, "request_id": details.get("request_id"),
                                "session_ref": details.get("session_ref"),
                                "web_pid": details.get("process_pid"),
                                "source_ip": auth.source_ip if auth else None,
                                "at": _ts(auth.timestamp) if auth else _ts(row.created_at),
                                "payload_indicators": details.get("payload_indicators") or []})
    ev.http = list((await session.scalars(select(WebAccessLog).where(
        WebAccessLog.agent_id == agent_id, WebAccessLog.timestamp >= since).order_by(WebAccessLog.timestamp).limit(1000))).all())
    ev.instances = list((await session.scalars(select(ProcessInstance).where(
        ProcessInstance.agent_id == agent_id, ProcessInstance.last_seen >= since))).all())
    ev.has_process_history = bool(ev.instances)
    ev.flows = list((await session.scalars(select(Flow).where(
        Flow.agent_id == agent_id, Flow.created_at >= since, Flow.socket_evidence.is_not(None),
    ).order_by(Flow.created_at))).all())
    return ev


def _is_web(inst: ProcessInstance, ev: Evidence) -> bool:
    if inst.pid in ev.web_pids:  # HTTP telemetry names this PID as the process that served a request
        return True
    # A shell is never the web server, even when its command line names one: logrotate's postrotate
    # `sh -c "/etc/init.d/apache2 reload"` and the init script itself (comm "apache2", exe /bin/dash)
    # only manage the service. Treating them as the server made the daily cron run look like RCE.
    if _proc_kind(inst) == "shell":
        return False
    return bool(WEB_SERVICE.search(f"{inst.exe} {inst.cmdline}"))


def _children(inst: ProcessInstance, ev: Evidence) -> List[ProcessInstance]:
    if ev.by_parent is None:  # built once per evaluation: thousands of instances, many lookups
        ev.by_parent = {}
        for item in ev.instances:
            ev.by_parent.setdefault(item.parent_pid, []).append(item)
    start = inst.process_start_time or 0
    return [c for c in ev.by_parent.get(inst.pid, ()) if c.id != inst.id
            and (c.process_start_time or 0) >= start - 0.01]


def build_chains(ev: Evidence) -> List[Chain]:
    chains: List[Chain] = []
    webs = [i for i in ev.instances if _is_web(i, ev)]

    def chain_for(inst: Optional[ProcessInstance], pid: Optional[int], at: Optional[float]) -> Chain:
        key = inst.pid if inst else pid
        chain = next((c for c in chains if c.anchor_pid == key and c.covers(at)), None)
        if chain is None:
            chain = Chain(anchor=inst, anchor_pid=key)
            chains.append(chain)
        elif inst is not None and chain.anchor is None:
            chain.anchor = inst
        return chain

    # Process stages: unexpected shell/interpreter children of a web service process and their descendants,
    # in start order so that episodes of one web PID form chronologically.
    spawned = sorted(((web, child) for web in webs for child in _children(web, ev)),
                     key=lambda pair: pair[1].process_start_time or 0)
    for web, child in spawned:
        kind = _proc_kind(child)
        if kind is None:
            continue
        command = next((c for c in ev.commands if c.get("child_pid") == child.pid and c.get("child_spawned_at")
                        and child.process_start_time
                        and abs(c["child_spawned_at"] - child.process_start_time) <= 3), None)
        descendants = _descendants(child, ev)
        chained = kind == "shell" and bool(SHELL_CHAIN.search(_shell_command(child.cmdline)))
        injected = bool(command and command.get("shell_indicators"))
        # A web app that legitimately runs `sh -c ping ...` is not a stage; injection, chaining or
        # further program execution from the spawned process is.
        if not (chained or injected or kind == "interpreter" or any(_proc_kind(d) for d in descendants)):
            continue
        chain = chain_for(web, web.pid, child.process_start_time)
        chain.extend(child.process_start_time, execution=True)
        chain.processes[web.id] = web
        chain.processes[child.id] = child
        for d in descendants:
            chain.processes[d.id] = d
        reason = ("dòng lệnh shell chứa ký tự nối lệnh" if chained else
                  "liên kết với request có chỉ báo injection" if injected else
                  "web process sinh interpreter" if kind == "interpreter" else
                  "shell tiếp tục thực thi chương trình khác")
        chain.conditions["web_spawned_shell"].hit(
            "OBSERVED", child.id, child.process_start_time,
            f"{web.name or _base(web.exe)} (PID {web.pid}) → {child.name} (PID {child.pid}): {reason}",
            link="process_history: parent PID + start time")
        if command:
            chain.conditions["command_injection"].hit(
                "CORRELATED", command["evidence_id"], command["at"],
                f"Request {command['path']} sinh shell PID {child.pid}",
                link="child_pid + spawn time (±3 s)")

    # HTTP stages: attach to the chain of the web process that served them.
    # Logins carry no web PID: they join an episode in _http_conditions (time window + session/IP), never start one.
    for item in sorted(ev.commands + ev.uploads + [b for b in ev.bypasses if b.get("web_pid")],
                       key=lambda i: i.get("at") or 0):
        pid = item.get("web_pid")
        anchor = _instance_for_pid(pid, item.get("at"), ev) if pid else None
        if anchor is None and pid is None:
            anchor = next((c.anchor for c in chains if c.anchor and c.covers(item.get("at"))), None)
        chain = chain_for(anchor, pid if pid else (anchor.pid if anchor else None), item.get("at"))
        chain.extend(item.get("at"))
        item["episode"] = id(chain)
        if item.get("source_ip") and item["source_ip"] not in chain.source_ips and item["source_ip"] != "unknown":
            chain.source_ips.append(item["source_ip"])
        if item.get("request_id") and item["request_id"] not in chain.request_ids:
            chain.request_ids.append(item["request_id"])

    # Fallback process-identity correlation when wrapper /bin/sh exited before polling (or proc_connector missed it)
    # and the payload interpreter/shell was re-parented (parent_pid == 1 or dead wrapper child_pid).
    for command in ev.commands:
        c_pid = command.get("child_pid")
        c_at = command.get("child_spawned_at") or command.get("at")
        if not c_at:
            continue
        refs = [r for r in (command.get("referenced_upload_files") or []) if r]
        target_chain = next((c for c in chains if id(c) == command.get("episode")), None)
        if target_chain is None:
            continue
        for inst in ev.instances:
            if target_chain.anchor and inst.id == target_chain.anchor.id:
                continue
            if inst.id in target_chain.processes or _proc_kind(inst) is None:
                continue
            start = inst.process_start_time
            if not start or not (c_at - 1.0 <= start <= c_at + 15.0):
                continue
            cmd = inst.cmdline or ""
            child_match = bool(c_pid and inst.parent_pid == c_pid)
            file_match = any(ref in cmd for ref in refs) or (_proc_kind(inst) == "interpreter" and any(t in cmd for t in TEMP_DIRS))
            if not (child_match or (inst.parent_pid in (1, command.get("web_pid"), c_pid) and file_match)):
                continue
            target_chain.extend(start, execution=True)
            target_chain.processes[inst.id] = inst
            for desc in _descendants(inst, ev):
                target_chain.processes[desc.id] = desc
            target_chain.conditions["web_spawned_shell"].hit(
                "CORRELATED", inst.id, start,
                f"PID {inst.pid} ({inst.name}) khớp cửa sổ lệnh tiêm tại {command.get('path')} (wrapper child_pid={c_pid})",
                link="command child_pid + spawn window + file_path")
            target_chain.conditions["command_injection"].hit(
                "CORRELATED", command["evidence_id"], command["at"],
                f"Request {command['path']} tương quan với tiến trình PID {inst.pid}",
                link="command child_pid + spawn window")

    for chain in chains:
        _infer_requests(chain, ev)
        _http_conditions(chain, ev)
        _execution_conditions(chain, ev)
        _network_condition(chain, ev)
    return [c for c in chains if any(c.conditions[s].matched for s in STAGES)]


def _infer_requests(chain: Chain, ev: Evidence):
    """Requests that probably caused a spawned shell when the web app reports no child PID.

    Same Agent + same web service + the request finished while/just after the shell ran. This is an
    INFERRED link: shown to the analyst, never scored and never used to pick an IP to block.
    """
    linked = {c.get("evidence_id") for c in ev.commands}
    for inst in chain.processes.values():
        if chain.anchor and inst.id == chain.anchor.id or _proc_kind(inst) != "shell" or not inst.process_start_time:
            continue
        if any(c.get("child_pid") == inst.pid for c in ev.commands):
            continue  # a stronger (CORRELATED) link exists
        start = inst.process_start_time
        for log in ev.http:
            at = _ts(log.timestamp)
            if log.id in linked or at is None or not (start - 2 <= at <= start + 15):
                continue
            try:
                raw = json.loads(log.raw_message or "{}")
            except ValueError:
                raw = {}
            if raw.get("service") not in (None, "flask_web"):
                continue
            item = {"evidence_id": log.id, "request_id": raw.get("request_id"), "path": log.path, "method": log.method,
                    "status": log.status_code, "source_ip": log.src_ip, "at": _iso(at), "shell_pid": inst.pid,
                    "link": "INFERRED",
                    "basis": "Cùng Agent và web service; request kết thúc trong lúc shell chạy. Web app chưa báo PID tiến trình con nên không xác nhận được."}
            known = next((r for r in chain.inferred_requests if r["evidence_id"] == log.id), None)
            if known is None:
                chain.inferred_requests.append(item)
            elif inst.pid not in known.setdefault("shell_pids", [known["shell_pid"]]):
                known["shell_pids"].append(inst.pid)  # one request, several shells of the same command line


def _instance_for_pid(pid: int, at: Optional[float], ev: Evidence) -> Optional[ProcessInstance]:
    candidates = [i for i in ev.instances if i.pid == pid and (at is None or (i.process_start_time or 0) <= at)]
    return max(candidates, key=lambda i: i.process_start_time or 0, default=None)


def _descendants(root: ProcessInstance, ev: Evidence, depth: int = 4) -> List[ProcessInstance]:
    out, frontier = [], [root]
    for _ in range(depth):
        nxt = []
        for parent in frontier:
            for child in _children(parent, ev):
                if child not in out:
                    out.append(child)
                    nxt.append(child)
        frontier = nxt
    return out


def _shell_command(cmdline: str) -> str:
    match = re.search(r"\s-c\s+(.*)$", cmdline or "")
    return match.group(1) if match else ""


def _http_conditions(chain: Chain, ev: Evidence):
    sessions = set()
    ips = set(chain.source_ips)
    mine = id(chain)
    commands = [c for c in ev.commands if c.get("episode") == mine]
    for command in commands:
        if command.get("shell_indicators"):
            chain.conditions["command_injection"].hit(
                "OBSERVED", command["evidence_id"], command["at"],
                f"{command['path']}: tham số đi vào shell chứa {', '.join(command['shell_indicators'])}; "
                f"kết quả thực thi: {command.get('execution_result')}",
                request_id=command.get("request_id"), execution_result=command.get("execution_result"))
            if command.get("session_ref"):
                sessions.add(command["session_ref"])
    for upload in [u for u in ev.uploads if u.get("episode") == mine]:
        if upload.get("script_or_binary") or upload.get("outside_upload_dir"):
            chain.conditions["suspicious_upload"].hit(
                "OBSERVED", upload["evidence_id"], upload["at"],
                f"Lưu {upload.get('upload_path')} ({upload.get('upload_size')} byte, sha256 "
                f"{(upload.get('upload_sha256') or '')[:12]}…); chỉ xác nhận đã lưu, chưa xác nhận đã thực thi",
                upload_path=upload.get("upload_path"), upload_sha256=upload.get("upload_sha256"))
            if upload.get("session_ref"):
                sessions.add(upload["session_ref"])
    for bypass in ev.bypasses:
        if bypass.get("episode", mine) != mine or not chain.covers(bypass.get("at")):
            continue
        same_session = bypass.get("session_ref") and bypass["session_ref"] in sessions
        same_source = bypass.get("source_ip") and bypass["source_ip"] in ips
        if not (same_session or same_source):
            continue  # no key links this login to the chain
        chain.conditions["auth_bypass"].hit(
            "OBSERVED", bypass["evidence_id"], bypass["at"],
            "Đăng nhập được cấp phiên nhưng thông tin gửi lên không khớp tài khoản trả về"
            + (f"; chỉ báo: {', '.join(bypass['payload_indicators'])}" if bypass["payload_indicators"] else ""),
            link=("session_ref (cùng phiên với request sau)" if same_session else
                  "cùng source IP trong cửa sổ thời gian" if same_source else None))
        if bypass.get("source_ip") and bypass["source_ip"] not in chain.source_ips:
            chain.source_ips.append(bypass["source_ip"])


def _execution_conditions(chain: Chain, ev: Evidence):
    paths = {u["upload_path"]: u for u in ev.uploads if u.get("upload_path") and u.get("episode") == id(chain)}
    prior_paths = {u["upload_path"]: u for u in ev.prior_uploads if u.get("upload_path")}
    names = {n for c in ev.commands if c.get("episode") == id(chain) for n in (c.get("referenced_upload_files") or [])}
    for inst in list(chain.processes.values()):
        if chain.anchor and inst.id == chain.anchor.id:
            continue
        cmd = inst.cmdline or ""
        upload = next((u for p, u in paths.items() if p in cmd), None)
        prior_upload = None if upload else next((u for p, u in prior_paths.items() if p in cmd), None)
        matched_upload = upload or prior_upload
        referenced = next((n for n in names if re.search(rf"/{re.escape(n)}(?:\s|$)", cmd)), None)
        temp_script = _proc_kind(inst) == "interpreter" and any(t in cmd for t in TEMP_DIRS)
        if matched_upload or referenced:
            chain.conditions["uploaded_file_execution"].hit(
                "CORRELATED", inst.id, inst.process_start_time,
                f"PID {inst.pid} `{cmd[:160]}` chạy file "
                + (f"đã upload {matched_upload['upload_path']}" if matched_upload else f"{referenced} được request nhắc tới")
                + " (khớp theo đường dẫn; chưa so sánh hash nội dung)",
                link="đường dẫn file trong command line",
                upload_evidence_id=matched_upload["evidence_id"] if matched_upload else None)
            if matched_upload:
                chain.conditions["uploaded_file_execution"].evidence_ids.append(matched_upload["evidence_id"])
            if prior_upload:
                chain.conditions["suspicious_upload"].hit(
                    "CORRELATED", prior_upload["evidence_id"], prior_upload["at"],
                    f"Upload trước đó {prior_upload.get('upload_path')} ({prior_upload.get('upload_size')} byte, "
                    f"sha256 {(prior_upload.get('upload_sha256') or '')[:12]}…) được thực thi sau đó",
                    link="đường dẫn file trong command line với lịch sử upload",
                    upload_path=prior_upload.get("upload_path"), upload_sha256=prior_upload.get("upload_sha256"))
                if prior_upload.get("source_ip") and prior_upload["source_ip"] not in chain.source_ips and prior_upload["source_ip"] != "unknown":
                    chain.source_ips.append(prior_upload["source_ip"])
        elif temp_script:
            chain.conditions["uploaded_file_execution"].hit(
                "CORRELATED", inst.id, inst.process_start_time,
                f"PID {inst.pid} chạy script trong thư mục tạm: `{cmd[:160]}` (không có bản ghi upload tương ứng)",
                link="thư mục tạm trong command line")
        if inst.euid == 0 and _proc_kind(inst):
            chain.conditions["privileged_execution"].hit(
                "OBSERVED", inst.id, inst.process_start_time,
                f"PID {inst.pid} ({inst.name}) chạy với euid 0 (root)")


def _network_condition(chain: Chain, ev: Evidence):
    keys = {(i.pid, i.process_start_time): i for i in chain.processes.values()
            if not (chain.anchor and i.id == chain.anchor.id)}
    if not keys:
        return
    seen = set()
    for flow in ev.flows:
        socket = flow.socket_evidence or {}
        if not str(socket.get("attribution") or "").startswith("inode_verified"):
            continue
        for holder in socket.get("holders") or []:
            inst = keys.get((holder.get("pid"), holder.get("process_start_time")))
            if inst is None or socket.get("direction") == "inbound":
                continue
            ident = (flow.dst_ip, flow.dst_port, flow.src_port, inst.id)
            if ident in seen:
                continue
            seen.add(ident)
            stdio = bool(holder.get("socket_stdio"))
            chain.network.append({"flow_id": flow.id, "src": f"{flow.src_ip}:{flow.src_port}",
                                  "dst": f"{flow.dst_ip}:{flow.dst_port}", "direction": socket.get("direction"),
                                  "process_id": inst.id, "pid": inst.pid, "socket_stdio": stdio,
                                  "first_seen": socket.get("first_seen")})
            chain.conditions["outbound_connection"].hit(
                "OBSERVED", flow.id, _ts(socket.get("first_seen")) or _ts(flow.created_at),
                f"PID {inst.pid} giữ socket tới {flow.dst_ip}:{flow.dst_port} (xác minh qua inode)"
                + ("; stdin/stdout gắn vào socket (shell tương tác qua mạng)" if stdio else ""),
                link="socket inode + PID + start time", destination=f"{flow.dst_ip}:{flow.dst_port}")


def assess(chain: Chain, ev: Evidence) -> Dict[str, Any]:
    c = chain.conditions
    matched = [k for k in WEIGHTS if c[k].matched]
    stages = [k for k in STAGES if c[k].matched]
    execution = any(c[k].matched for k in EXECUTION)
    total = sum(WEIGHTS[k] for k in matched)
    score = min(100, total)
    if execution and c["outbound_connection"].matched:
        severity, reason = IncidentSeverity.CRITICAL, ("Thực thi mã từ web process đã được quan sát và tiến trình "
                                                        "đó giữ kết nối ra ngoài")
        score = max(score, 90)
    elif execution:
        severity, reason = IncidentSeverity.HIGH, "Web process thực thi shell/interpreter bất thường"
        score = max(score, 70)
    elif len(stages) >= 2:
        severity, reason = IncidentSeverity.MEDIUM, "Nhiều giai đoạn tấn công web nhưng chưa thấy thực thi mã"
        score = min(score, 69)
    else:
        return {"create": False}  # one HTTP-side signal alone stays with the per-request detectors
    missing = {
        "web_spawned_shell": "Không có bản ghi tiến trình con bất thường của web process"
        + ("" if ev.has_process_history else " (chưa có lịch sử tiến trình từ Agent)"),
        "uploaded_file_execution": "Không thấy tiến trình chạy file đã upload hoặc script trong thư mục tạm",
        "outbound_connection": "Không có socket đi ra được xác minh thuộc cây tiến trình này",
        "privileged_execution": "Không có tiến trình trong chuỗi chạy với euid 0",
        "auth_bypass": "Không có bản ghi đăng nhập bị vượt xác thực liên kết với chuỗi",
        "suspicious_upload": "Không có upload script/binary trong cửa sổ",
        "command_injection": "Không có request mang chỉ báo injection liên kết với chuỗi",
    }
    conditions = []
    for key in WEIGHTS:
        cond = c[key]
        conditions.append({
            "id": key, "label": LABELS[key], "status": cond.status, "weight": WEIGHTS[key],
            "contribution": WEIGHTS[key] if cond.matched else 0, "evidence_ids": cond.evidence_ids[:20],
            "observed_at": _iso(cond.observed_at), "detail": cond.detail if cond.matched else missing[key],
            "link": cond.link, **({k: v for k, v in cond.data.items() if v is not None} if cond.matched else {}),
        })
    return {
        "create": True, "severity": severity, "score": float(score), "severity_reason": reason,
        "conditions": conditions, "matched": matched, "execution_observed": execution,
        "score_breakdown": {"sum_of_weights": total, "cap": 100, "final": score,
                            "rule": "CRITICAL: thực thi + kết nối ra; HIGH: thực thi; MEDIUM: ≥2 giai đoạn, chưa thực thi"},
    }


def _fingerprint(agent_id: str, chain: Chain) -> str:
    # Web service PID (known from HTTP telemetry before process history) + the episode start: the first
    # web-spawned process, else the first request of the episode. A later exploitation of the same,
    # still running service is a new incident.
    start = chain.exec_start if chain.exec_start is not None else chain.first_at
    return hashlib.sha256(json.dumps([RULE_ID, "episode", agent_id, chain.anchor_pid,
                                      round(start) if start is not None else None]).encode()).hexdigest()


async def _pending_intrusion(session, agent_id: str, chain: Chain, now: datetime) -> Optional[Incident]:
    """An open HTTP-only (no execution yet) incident of the same web PID that this episode continues."""
    if chain.exec_start is None or chain.first_at is None:
        return None
    rows = (await session.scalars(select(Incident).where(
        Incident.agent_id == agent_id, Incident.notes == f"risk_source:{RULE_ID}",
        Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, IncidentStatus.CONTAINED]),
        Incident.updated_at >= now - INCIDENT_REUSE,
    ).order_by(Incident.updated_at.desc()))).all()
    for row in rows:
        doc = (row.detection_evidence or {}).get("chain") or {}
        last = _ts(doc.get("last_activity_at"))
        if (not doc.get("execution_observed") and (doc.get("anchor") or {}).get("pid") == chain.anchor_pid
                and last is not None and chain.first_at - EPISODE_GAP <= last <= chain.last_at + EPISODE_GAP):
            return row
    return None


async def _related_incidents(session, agent_id: str, chain: Chain, since: datetime, exclude: Optional[str]):
    rows = (await session.scalars(select(Incident).where(
        Incident.agent_id == agent_id, Incident.created_at >= since,
        Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, IncidentStatus.CONTAINED]),
    ).order_by(Incident.created_at.desc()))).all()  # the most recent first: the list is capped
    related = []
    inferred = {r["request_id"]: r for r in chain.inferred_requests if r.get("request_id")}
    inferred_ips = {r["source_ip"] for r in chain.inferred_requests if r.get("source_ip")}
    shell_peers = {n["dst"].rsplit(":", 1)[0] for n in chain.network if n.get("socket_stdio")}
    for inc in rows:
        if inc.id == exclude or (inc.detection_evidence or {}).get("rule_id") == RULE_ID:
            continue
        behavior = (inc.detection_evidence or {}).get("behavior") or {}
        source = behavior.get("source_ip")
        is_http = behavior.get("evidence_type") == "http" or behavior.get("source") == "auth_events"
        if behavior.get("request_id") in chain.request_ids or (source in chain.source_ips and is_http):
            related.append({"id": inc.id, "title": inc.title, "link": "CORRELATED", "basis": "cùng request_id/source IP"})
        elif source in shell_peers and is_http:
            related.append({"id": inc.id, "title": inc.title, "link": "CORRELATED",
                            "basis": "IP nguồn của incident này là đích của reverse shell trong chuỗi"})
        elif behavior.get("request_id") in inferred:
            related.append({"id": inc.id, "title": inc.title, "link": "INFERRED",
                            "basis": "request của incident này có thể đã khởi chạy shell trong chuỗi"})
        elif source in inferred_ips and is_http:
            related.append({"id": inc.id, "title": inc.title, "link": "INFERRED",
                            "basis": "cùng IP nguồn với request có thể đã khởi chạy shell"})
    return related[:20]


async def _cross_link(session, chain_incident_id: str, related: List[Dict[str, Any]]):
    """Point each related per-request incident at the chain incident (its own severity is untouched)."""
    for item in related:
        inc = await session.get(Incident, item["id"])
        if inc is None:
            continue
        evidence = dict(inc.detection_evidence or {})
        link = {"incident_id": chain_incident_id, "link": item["link"], "basis": item["basis"]}
        if evidence.get("correlated_chain") != link:
            evidence["correlated_chain"] = link
            inc.detection_evidence = evidence


async def correlate(session, agent_id: str, now: Optional[datetime] = None) -> List[Incident]:
    now = now or datetime.now(timezone.utc)
    ev = await load(session, agent_id, now)
    if not (ev.commands or ev.uploads or ev.bypasses or ev.instances):
        return []
    touched = []
    for chain in build_chains(ev):
        result = assess(chain, ev)
        if not result["create"]:
            continue
        incident = await _upsert(session, agent_id, chain, result, ev, now)
        if incident is not None:
            touched.append(incident)
    return touched


async def _upsert(session, agent_id, chain: Chain, result, ev: Evidence, now: datetime) -> Optional[Incident]:
    fingerprint = _fingerprint(agent_id, chain)
    existing = (await session.scalars(select(Incident).where(
        Incident.agent_id == agent_id, Incident.fingerprint == fingerprint,
        Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, IncidentStatus.CONTAINED]),
        or_(Incident.label.is_(None), Incident.label != "false_positive"),
        Incident.updated_at >= now - INCIDENT_REUSE,
    ).order_by(Incident.updated_at.desc()))).first()
    if existing is None:
        existing = await _pending_intrusion(session, agent_id, chain, now)
        if existing is not None:
            existing.fingerprint = fingerprint  # the intrusion became an execution of the same episode
    processes = sorted(chain.processes.values(), key=lambda i: i.process_start_time or 0)
    times = [t for t in (_ts(c["observed_at"]) for c in result["conditions"] if c["observed_at"]) if t]
    chain_doc = {
        "anchor": _proc(chain.anchor) if chain.anchor else {"pid": chain.anchor_pid},
        "source_ips": chain.source_ips, "request_ids": chain.request_ids[:50],
        "conditions": result["conditions"], "score_breakdown": result["score_breakdown"],
        "severity": result["severity"].value, "severity_reason": result["severity_reason"],
        "execution_observed": result["execution_observed"],
        "process_tree": [_proc(p) for p in processes], "network": chain.network[:20],
        "first_activity_at": _iso(min(times)) if times else None, "last_activity_at": _iso(max(times)) if times else None,
        "status_basis": "OBSERVED = một bản ghi telemetry thể hiện trực tiếp; CORRELATED = ghép các nguồn qua khóa liên kết",
        "inferred_requests": chain.inferred_requests[:10],
    }
    chain_doc["related_incidents"] = await _related_incidents(session, agent_id, chain, now - WINDOW,
                                                              existing.id if existing else None)
    digest = hashlib.sha256(json.dumps(chain_doc, sort_keys=True, default=str).encode()).hexdigest()
    factors = [{"rule": c["id"], "score": c["contribution"], "reason": c["detail"], "status": c["status"],
                "evidence_ids": c["evidence_ids"]} for c in result["conditions"] if c["contribution"]]
    title_kind = "Web Application Compromise" if result["execution_observed"] else "Web Application Intrusion"
    title = f"{title_kind} on Agent '{agent_id}' (Score: {result['score']:.0f})"
    shells = [n["dst"] for n in chain.network if n.get("socket_stdio")]
    if result["execution_observed"] and shells:
        title = (f"{title_kind}: reverse shell to {', '.join(dict.fromkeys(shells))} "
                 f"on Agent '{agent_id}' (Score: {result['score']:.0f})")
    if existing is not None:
        previous = existing.detection_evidence or {}
        if previous.get("chain_digest") == digest:
            return None
        previous_stages = {c["id"] for c in (previous.get("chain") or {}).get("conditions", []) if c.get("contribution")}
        await _cross_link(session, existing.id, chain_doc["related_incidents"])
        existing.detection_evidence = {
            **previous, "rule_id": RULE_ID, "rule_version": RULE_VERSION, "factors": factors, "chain": chain_doc,
            "chain_digest": digest, "last_received_at": now.isoformat(),
            "observations": int(previous.get("observations", 1)) + 1, "risk_calculated_at": now.isoformat(),
        }
        escalated = SEVERITY_RANK[result["severity"]] > SEVERITY_RANK.get(existing.severity, 0)
        if result["score"] >= existing.risk_score:
            existing.risk_score = result["score"]
            existing.severity = result["severity"]
            existing.title = title
        context = getattr(session, "info", {})
        if context.get("defer_incident_events") is True:
            context.setdefault("dashboard_events", []).append({
                "type": "INCIDENT_UPDATED", "agent_id": agent_id, "data": {"id": existing.id},
            })
            if escalated or set(result["matched"]) != previous_stages:
                # Only a new stage or severity requires AI re-triage.
                context.setdefault("new_incident_ids", []).append(existing.id)
        existing.updated_at = now
        session.add(IncidentNote(id=f"note_{uuid.uuid4().hex[:12]}", incident_id=existing.id, user="detection_engine",
                                 content=f"Chuỗi tấn công cập nhật: {', '.join(result['matched'])} "
                                      f"(điểm {result['score']:.0f}, {result['severity'].value}).",
                                 created_at=now))
        await session.flush()
        return existing
    inc = Incident(
        id=f"inc_{uuid.uuid4().hex[:12]}", title=title, severity=result["severity"], status=IncidentStatus.OPEN,
        agent_id=agent_id, risk_score=result["score"], fingerprint=fingerprint, notes=f"risk_source:{RULE_ID}",
        description=(f"{result['severity_reason']}. Điều kiện khớp: "
                     + ", ".join(LABELS[k] for k in result["matched"]) + "."),
        detection_evidence={
            "rule_id": RULE_ID, "rule_version": RULE_VERSION, "risk_calculated_at": now.isoformat(),
            "first_seen": now.isoformat(), "last_received_at": now.isoformat(), "observations": 1,
            "factors": factors, "chain": chain_doc, "chain_digest": digest,
        },
    )
    session.add(inc)
    await session.flush()
    await _cross_link(session, inc.id, chain_doc["related_incidents"])
    session.add(IncidentNote(id=f"note_{uuid.uuid4().hex[:12]}", incident_id=inc.id, user="detection_engine",
                             content=f"Tạo bởi {RULE_ID}: {result['severity_reason']}.", created_at=now))
    context = getattr(session, "info", {})
    if context.get("defer_incident_events") is True:  # WebSocket path: triage/broadcast after commit
        context.setdefault("new_incident_ids", []).append(inc.id)
        context.setdefault("dashboard_events", []).append({"type": "INCIDENT_NEW", "data": [{
            "id": inc.id, "title": inc.title, "severity": inc.severity.value, "risk_score": inc.risk_score,
            "agent_id": agent_id}]})
    logger.warning("web_compromise_chain: incident %s for Agent %s (%s, %s)", inc.id, agent_id,
                   result["severity"].value, ",".join(result["matched"]))
    return inc
