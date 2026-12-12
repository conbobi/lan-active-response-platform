import os
import hashlib
import re
import json
import logging
from datetime import datetime, timedelta, timezone
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

if __package__:
    from .vulnerable_web.http_evidence import ACCOUNT, SQL_PATTERNS, sql_indicators
else:
    from vulnerable_web.http_evidence import ACCOUNT, SQL_PATTERNS, sql_indicators


def syslog_timestamp(line):
    iso = re.match(r"^(\d{4}-\d{2}-\d{2}T\S+)", line)
    if iso:
        try:
            stamp = datetime.fromisoformat(iso[1])
            return stamp.astimezone(timezone.utc).isoformat() if stamp.tzinfo is not None else None
        except ValueError:
            return None
    legacy = re.match(r"^([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})\s", line)
    if legacy:
        now = datetime.now().astimezone()
        try:
            date = datetime.strptime(f"{now.year} {legacy[1]}", "%Y %b %d %H:%M:%S")
            if date.astimezone() > now + timedelta(days=1):
                date = date.replace(year=date.year - 1)
            if abs(now - date.astimezone()) <= timedelta(days=2):
                return date.astimezone(timezone.utc).isoformat()
        except ValueError:
            return None
    return None


class AuthMonitor:
    """
    Monitors Linux authentication logs (SSH, PAM, Web Application logins)
    for failed and successful authentication events.
    Supports multi-file tracking and preserves seek pointers per file.
    """

    LOG_PATHS = [
        "/home/webuser/vulnerable_web/auth.log", # Flask web auth log
        "/var/log/vulnerable_web/auth.log",      # Production web auth log
        "/var/log/auth.log",                     # Ubuntu/Debian SSH/PAM
        "/var/log/secure",                       # CentOS/RHEL/Fedora
    ]
    LAB_LOG_PATHS = ["/tmp/auth.log", "/tmp/web_auth.log"]

    FAILED_SSH_RE = re.compile(
        r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port \d+ ssh2",
        re.IGNORECASE
    )
    ACCEPTED_SSH_RE = re.compile(
        r"Accepted (?P<method>password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port \d+ ssh2",
        re.IGNORECASE
    )
    # rsyslog collapses identical consecutive lines: "sshd[42]: message repeated 2 times: [ Failed password for
    # root from 192.0.2.1 port 55738 ssh2]" stands for two attempts, not one.
    REPEATED_RE = re.compile(r"message repeated (?P<times>\d{1,6}) times:\s*\[", re.IGNORECASE)
    FAILED_PAM_RE = re.compile(
        r"pam_unix\((?P<service>[^:\s]+):auth\): authentication failure;.*rhost=(?P<ip>\S*)\s+user=(?P<user>\S*)",
        re.IGNORECASE
    )
    WEB_AUTH_RE = re.compile(
        r"\[WEB_AUTH\]\s+status=(?P<status>\S+)\s+username=(?P<user>\S+)\s+ip=(?P<ip>\S+)(?:\s+service=(?P<svc>\S+))?",
        re.IGNORECASE
    )

    def __init__(self, agent_id: str = "agent"):
        self.agent_id = agent_id
        self.LOG_PATHS = list(self.LOG_PATHS)
        # Always monitor web auth logs and lab paths
        self.LOG_PATHS.extend(self.LAB_LOG_PATHS)
        self.LOG_PATHS.extend([
            "/opt/larp-agent/vulnerable_web/auth.log",
            os.path.expanduser("~/vulnerable_web/auth.log"),
        ])
        self.LOG_PATHS = list(dict.fromkeys(self.LOG_PATHS))
        self.file_positions: Dict[str, int] = {}
        # Initialize file positions to EOF for existing files
        for p in self.LOG_PATHS:
            if os.path.exists(p) and os.path.isfile(p):
                try:
                    self.file_positions[p] = os.path.getsize(p)
                except Exception:
                    self.file_positions[p] = 0

    def _get_active_files(self) -> List[str]:
        return [p for p in self.LOG_PATHS if os.path.exists(p) and os.path.isfile(p)]

    def get_new_events(self) -> List[Dict[str, Any]]:
        """Read newly appended lines from all active auth log files and extract auth events."""
        events: List[Dict[str, Any]] = []
        now_iso = datetime.now(timezone.utc).isoformat()

        active_files = self._get_active_files()
        for log_path in active_files:
            last_pos = self.file_positions.get(log_path, 0)
            try:
                curr_size = os.path.getsize(log_path)
                if curr_size < last_pos:
                    # Log rotation or truncation
                    last_pos = 0

                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    f.seek(last_pos)
                    lines = f.readlines()
                    self.file_positions[log_path] = f.tell()

                for line_index, line in enumerate(lines):
                    local_id = hashlib.sha256(f"{log_path}:{last_pos}:{line_index}:{line}".encode()).hexdigest()
                    line_str = line.strip()
                    if not line_str:
                        continue

                    if line_str.startswith("{"):
                        try:
                            payload = json.loads(line_str)
                        except json.JSONDecodeError:
                            logger.debug("Invalid JSON authentication record")
                            continue
                        if not isinstance(payload, dict):
                            continue
                        st = str(payload.get("status") or "").lower()
                        if not st:
                            st = {
                                "WEB_AUTH_FAILED": "failed", "WEB_AUTH_SUCCESS": "success",
                                "WEB_AUTH_ERROR": "error",
                            }.get(payload.get("event_type"))
                        st = "success" if st in ("success", "ok", "authenticated") else st
                        if st not in ("success", "failed", "error"):
                            continue
                        stamp = payload.get("timestamp")
                        request_id = payload.get("request_id")
                        # Mirrors contain the same app ID or identical timestamped JSON.
                        event_id = request_id or (hashlib.sha256(line_str.encode()).hexdigest() if stamp else None)
                        username = payload.get("username") or payload.get("user")
                        indicators = sql_indicators(username)
                        supplied = payload.get("payload_indicators")
                        if isinstance(supplied, list):
                            indicators.update(item for item in supplied if isinstance(item, str) and item in SQL_PATTERNS)
                        events.append({
                            "agent_id": self.agent_id,
                            "service": payload.get("service") or payload.get("app") or "flask_web",
                            "source_ip": payload.get("source_ip") or payload.get("ip") or payload.get("client_ip"),
                            "username": username if isinstance(username, str) and ACCOUNT.fullmatch(username) and not indicators else None,
                            "status": st, "count": payload.get("count", 1), "timestamp": stamp or now_iso,
                            "timestamp_source": payload.get("timestamp_source") or ("log" if stamp else "agent_receipt"),
                            "event_id": event_id,
                            **({"session_ref": payload["session_ref"]} if isinstance(payload.get("session_ref"), str)
                               and re.fullmatch(r"[0-9a-f]{64}", payload["session_ref"]) else {}),
                            "payload_indicators": sorted(indicators),
                            **{key: payload[key] for key in (
                                "request_id", "method", "path", "http_status", "user_agent",
                                "auth_method",
                            ) if key in payload},
                            # Application-side authentication evidence (see vulnerable_web write_auth_event).
                            **{key: payload[key] for key in ("credential_match", "suspected_auth_bypass")
                               if type(payload.get(key)) is bool},
                            **({"auth_result": st}),
                        })
                        continue

                    # 2. Check Web Auth tag: [WEB_AUTH] status=failed username=admin ip=1.2.3.4
                    m_web = self.WEB_AUTH_RE.search(line_str)
                    if m_web:
                        st = m_web.group("status").lower()
                        st = "success" if st in ("success", "ok", "authenticated") else st
                        if st not in ("success", "failed", "error"):
                            continue
                        events.append({
                            "agent_id": self.agent_id,
                            "service": m_web.group("svc") or "flask_web",
                            "source_ip": m_web.group("ip"),
                            "username": m_web.group("user"),
                            "status": st,
                            "count": 1,
                            "timestamp": now_iso, "timestamp_source": "agent_receipt", "event_id": local_id
                        })
                        continue

                    log_time = syslog_timestamp(line_str)
                    timestamp_fields = {
                        "timestamp": log_time or now_iso, "timestamp_source": "log" if log_time else "agent_receipt",
                        "event_id": local_id,
                    }

                    # 3. Check Failed SSH
                    m_fail = self.FAILED_SSH_RE.search(line_str)
                    if m_fail:
                        repeated = self.REPEATED_RE.search(line_str)
                        events.append({
                            "agent_id": self.agent_id,
                            "service": "ssh",
                            "source_ip": m_fail.group("ip"),
                            "username": m_fail.group("user"),
                            "status": "failed",
                            "auth_method": "password",
                            "count": max(1, int(repeated.group("times"))) if repeated else 1,
                            **timestamp_fields
                        })
                        continue

                    # 4. Check Accepted SSH
                    m_succ = self.ACCEPTED_SSH_RE.search(line_str)
                    if m_succ:
                        events.append({
                            "agent_id": self.agent_id,
                            "service": "ssh",
                            "source_ip": m_succ.group("ip"),
                            "username": m_succ.group("user"),
                            "status": "success",
                            "auth_method": m_succ.group("method").lower(),
                            "count": 1,
                            **timestamp_fields
                        })
                        continue

                    # 5. Check PAM failure
                    m_pam = self.FAILED_PAM_RE.search(line_str)
                    # sshd also logs the failed password explicitly for the same attempt.
                    if m_pam and m_pam.group("service").lower() not in {"ssh", "sshd"}:
                        ip = m_pam.group("ip") or "127.0.0.1"
                        user = m_pam.group("user") or "unknown"
                        events.append({
                            "agent_id": self.agent_id,
                            "service": "pam",
                            "source_ip": ip,
                            "username": user,
                            "status": "failed",
                            "count": 1,
                            **timestamp_fields
                        })

            except Exception as e:
                logger.error(f"Error reading auth log '{log_path}': {e}")

        unique = {}
        for event in events:
            key = event.get("event_id") or object()
            unique.setdefault(key, event)
        return list(unique.values())


global_auth_monitor = AuthMonitor()
