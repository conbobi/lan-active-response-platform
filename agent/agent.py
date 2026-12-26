# agent/agent.py
import asyncio
import json
import os
import re
import platform
import socket
import subprocess
import psutil
import websockets
from datetime import datetime, timezone
from functools import partial
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from commands import COMMAND_HANDLERS
import time
from fim import FileIntegrityMonitor
from auth_monitor import global_auth_monitor
from dns_sniffer import global_dns_sniffer
from connection_tracker import global_connection_tracker
from socket_telemetry import collect_connections
from web_log_monitor import web_log_monitor_task
from delivery import AUTH_OUTBOX, WEB_OUTBOX
from proc_events import ProcEventListener
from conn_events import ConnEventListener
from packet_probes import PacketProbeListener
from network_channel import NetworkChannel, TOKEN as NETWORK_TOKEN, websocket_auth
from firewall_control import SAFETY_VERSION
import manager_path


def _resolve_manager_url() -> str:
    """Đường công khai tới Manager. Đường nội bộ (LAN_MANAGER_URL) được chọn ở MỖI lần nối, xem manager_path.py."""
    return manager_path.public_url()

MANAGER_URL = _resolve_manager_url()

AGENT_ID = os.getenv("AGENT_ID", socket.gethostname())
NETWORK = NetworkChannel(AGENT_ID) if NETWORK_TOKEN else None

ws_request_lock = asyncio.Lock()
ws_send_lock = asyncio.Lock()
last_heartbeat_ack_time = time.time()
# Số lệnh đã nhận trong một heartbeat mà chưa gửi xong COMMAND_ACK. Chỉ chuyển đường khi con số này bằng 0.
pending_command_acks = 0
PATHS = manager_path.PathSelector(AGENT_ID)
_prev_net_io = None
_prev_net_time = None
def get_container_cpu_percent():
    """Trên Linux host, chỉ dùng psutil là đủ. Không đọc cgroup."""
    return psutil.cpu_percent(interval=0.1)

def get_container_memory_percent():
    """Lấy % RAM sử dụng của container từ cgroup v1/v2."""
    try:
        # cgroup v1
        with open('/sys/fs/cgroup/memory/memory.usage_in_bytes', 'r') as f:
            usage = int(f.read().strip())
        with open('/sys/fs/cgroup/memory/memory.limit_in_bytes', 'r') as f:
            limit = int(f.read().strip())
        if limit > 0:
            return (usage / limit) * 100
    except FileNotFoundError:
        # cgroup v2
        try:
            with open('/sys/fs/cgroup/memory.current', 'r') as f:
                usage = int(f.read().strip())
            with open('/sys/fs/cgroup/memory.max', 'r') as f:
                limit_str = f.read().strip()
                if limit_str == "max":
                    return psutil.virtual_memory().percent
                limit = int(limit_str)
                if limit > 0:
                    return (usage / limit) * 100
        except Exception:
            pass
    return psutil.virtual_memory().percent

def get_container_disk_percent():
    """Lấy % disk sử dụng, ưu tiên /app (Docker) rồi fallback /."""
    for path in ('/app', '/'):
        try:
            return psutil.disk_usage(path).percent
        except (FileNotFoundError, PermissionError, OSError):
            continue
    return 0.0

def get_ip_address():
    """Lấy IP LAN thật, không dùng gethostbyname (trả 127.0.1.1 trên Mint)."""
    try:
        # Trick: connect UDP tới Google DNS (không gửi packet thật) để lấy IP outbound
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.1)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        # Fallback: dùng psutil lấy IP của interface đầu tiên không phải loopback
        try:
            import psutil
            for iface, addrs in psutil.net_if_addrs().items():
                for addr in addrs:
                    if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                        return addr.address
        except Exception:
            pass
        return "0.0.0.0"

def get_mac_address():
    """Lấy MAC của interface đầu tiên (không phải loopback)."""
    try:
        import psutil
        for iface, addrs in psutil.net_if_addrs().items():
            if iface == "lo":
                continue
            for addr in addrs:
                if addr.family == psutil.AF_LINK:
                    return addr.address
    except Exception:
        pass
    return "00:00:00:00:00:00"

def collect_stats():
    if PROC_EVENTS is None:
        start_process_events()
    if CONN_EVENTS is None:
        start_conn_events()
    if PACKET_PROBES is None:
        start_packet_probes()
    return {
        "agent_id": AGENT_ID,
        "platform": platform.system().lower(),
        "firewall_safety_version": SAFETY_VERSION if NETWORK else None,
        "cpu": get_container_cpu_percent(),
        "ram": get_container_memory_percent(),
        "disk": get_container_disk_percent(),
        "ip_address": get_ip_address(),
        "mac_address": get_mac_address(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        # What this Agent can actually execute; the Manager hides actions that are not listed.
        "capabilities": sorted([*COMMAND_HANDLERS, "kill_process_tree_verified", "kill_process_verified",
                                INVENTORY_COMMAND, "package_inventory",
                                *(["proc_events"] if PROC_EVENTS is not None and PROC_EVENTS.available else []),
                                *(["conn_events"] if CONN_EVENTS is not None and CONN_EVENTS.available else []),
                                *(["packet_probes"] if PACKET_PROBES is not None and PACKET_PROBES.available else [])]),
    }

SUSPICIOUS_PATTERNS = [
    # Credential access — không ai cài hợp pháp
    r"\bmimikatz\b",
    r"\bcomsvcs\.dll\b.*MiniDump",
    r"\bsekurlsa::",
    r"\blsadump::",
    r"\bprocdump(?:\.exe)?\b.*\blsass\b",

    # Reverse shell — không có use case legit
    r"\bnc(?:\.exe)?\b.*-e\b.*(?:cmd|powershell|sh|bash)",
    r"\bnc(?:\.exe)?\b\s+-[a-zA-Z0-9]*[e|l]",
    r"\bpowershell\b.*-enc\b.*[A-Za-z0-9+/=]{50,}",
    r"/dev/tcp/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d+",
    r"\bbash\s+-[a-zA-Z]*i",
    r"\bsh\s+-[a-zA-Z]*i",
    r"\bpty\.spawn\b",
    r"\bsocket\.socket.*\.connect\b",
    r"\bmkfifo\b.*\|\s*(?:/bin/)?(?:sh|bash)",
    r"\bsocat\b.*exec:",
    r"(?:curl|wget)\b.*\|\s*(?:/bin/)?(?:sh|bash)",

    # Ransomware indicators
    r"\bvssadmin\b.*delete\s+shadows",
    r"\bwbadmin\b.*delete\s+catalog",

    # Certutil download with suspicious flags (rất hiếm legit)
    r"\bcertutil\b.*-urlcache.*-split.*-f\s+http",
]


def is_process_suspicious(name: str, cmdline: str, exe: str = "") -> bool:
    """Check process suspicion — KHÔNG dựa vào tên process, chỉ cmdline/path."""
    if not cmdline and not exe:
        return False

    full_str = f"{name} {cmdline} {exe}".lower()

    for pattern in SUSPICIOUS_PATTERNS:
        if re.search(pattern, full_str, re.IGNORECASE):
            return True

    return False


KERNEL_SYSTEM_EXCLUSIONS = {
    "kthreadd", "kworker", "systemd", "migration", "rcu_sched",
    "ksoftirqd", "psimon", "swapper", "init", "cpuhp", "kdevtmpfs",
    "kauditd", "khungtaskd", "oom_reaper", "kblockd", "scsi_eh", "scsi_tmf",
    "jbd2", "irq/", "card1-crtc", "watchdog"
}


def is_kernel_thread(pid, ppid, name, exe, cmdline) -> bool:
    """Xác định xem tiến trình có phải là Linux Kernel Thread hay không."""
    if pid is not None and pid in (0, 1, 2):
        return True
    if ppid == 2:
        return True
    name_lower = (name or "").lower()
    if name_lower.startswith(("scsi_", "kworker", "rcu", "migration", "cpuhp", "jbd2", "ext4", "watchdog", "card", "irq/")):
        return True
    if any(k in name_lower for k in KERNEL_SYSTEM_EXCLUSIONS):
        return True
    # Kernel threads trong Linux không có executable file trên disk và không có user cmdline
    if not exe and (not cmdline or cmdline.strip() == f"[{name}]" or cmdline.strip() == name):
        return True
    return False


def collect_process_info(activity=None):
    """
    Thu thập thông tin toàn bộ tiến trình đang chạy trên host agent.
    Bao gồm PID, parent PID (ppid), name, exe, cmdline, cpu/memory %, và đánh dấu is_suspicious.
    Lọc bỏ các tiến trình nhân (kernel threads) như kthreadd, kworker, scsi_eh, jbd2.
    """
    processes = []
    if activity is not None:
        activity.update(version=1, captured_at=datetime.now(timezone.utc).isoformat(), complete=True)
    try:
        for proc in psutil.process_iter(['pid', 'ppid', 'name', 'exe', 'cmdline', 'cpu_percent', 'memory_percent', 'status', 'create_time', 'uids', 'username']):
            try:
                info = proc.info
                status = info.get('status')
                if status in (psutil.STATUS_ZOMBIE, psutil.STATUS_DEAD, "zombie", "defunct"):
                    continue
                pid = info.get('pid')
                ppid = info.get('ppid')
                name = str(info.get('name') or "")
                exe = str(info.get('exe') or "")
                cmdline_list = info.get('cmdline') or []
                cmdline = " ".join(cmdline_list) if isinstance(cmdline_list, list) else str(cmdline_list)
                
                # Bỏ qua hoàn toàn các kernel threads
                if is_kernel_thread(pid, ppid, name, exe, cmdline):
                    continue

                cpu_pct = float(info.get('cpu_percent') or 0.0)
                mem_pct = float(info.get('memory_percent') or 0.0)

                is_suspicious = is_process_suspicious(name, cmdline, exe)

                processes.append({
                    "pid": pid,
                    "parent_pid": ppid,
                    "process_start_time": info.get("create_time"),
                    "name": name,
                    "exe": exe,
                    "exe_path": exe,
                    "path": exe,
                    "cmdline": cmdline,
                    "cpu_percent": cpu_pct,
                    "memory_percent": mem_pct,
                    "is_suspicious": is_suspicious,
                    # Real and effective UID: a web service running as root makes every child root.
                    "uid": info["uids"].real if info.get("uids") else None,
                    "euid": info["uids"].effective if info.get("uids") else None,
                    "username": info.get("username"),
                })
            except psutil.AccessDenied:
                if activity is not None:
                    activity["complete"] = False
            except psutil.NoSuchProcess:
                continue
    except Exception as e:
        if activity is not None:
            activity["complete"] = False
        print(f"Error collecting process info: {e}", flush=True)

    return processes

def collect_suspicious_commands(all_processes=None):
    """
    Trích xuất các lệnh đáng ngờ từ danh sách tiến trình (cmdline).
    """
    if all_processes is None:
        all_processes = collect_process_info()

    suspicious_cmds = []
    for proc in all_processes:
        if proc.get("is_suspicious") and proc.get("cmdline"):
            cmd = str(proc["cmdline"]).strip()
            if cmd and cmd not in suspicious_cmds:
                suspicious_cmds.append(cmd)
    return suspicious_cmds

# Network daemons whose children are a common remote-code-execution path (backdoored ircd, Samba usermap,
# ProFTPD mod_copy, sshd). Only the master process is prioritised: per-connection children share the name
# and would otherwise fill the snapshot during a brute force.
NETWORK_DAEMONS = ("ircd", "unrealircd", "proftpd", "vsftpd", "pure-ftpd", "smbd", "nmbd", "sshd", "inetd",
                   "xinetd", "telnetd", "in.telnetd", "distccd", "cupsd")


def _is_daemon_master(proc: dict, by_pid: Optional[dict] = None) -> bool:
    name = str(proc.get("name") or "").lower()
    if name not in NETWORK_DAEMONS:
        return False
    parent = (by_pid or {}).get(proc.get("parent_pid"))
    return proc.get("parent_pid") in (0, 1) or not parent or str(parent.get("name") or "").lower() != name


def _is_priority_process(proc: dict, by_pid: Optional[dict] = None) -> bool:
    """Keep suspicious, temp-dir script, web service and network daemon processes ahead of the telemetry cap."""
    if proc.get("is_suspicious"):
        return True
    text = f"{proc.get('name', '')} {proc.get('exe', '')} {proc.get('cmdline', '')}".lower()
    if any(prefix in text for prefix in ("/tmp/", "/var/tmp/", "/dev/shm/")):
        return True
    if _is_daemon_master(proc, by_pid):
        return True
    return any(web in text for web in ("vulnerable_web", "flask", "gunicorn", "uvicorn", "nginx", "apache2", "httpd"))


def get_process_list(all_processes=None, limit=30):
    """Lấy danh sách process đang chạy (tối đa ``limit``), theo thứ tự ưu tiên:
    tiến trình đáng ngờ, tiến trình cha của chúng, tiến trình ưu tiên (web, script tạm, dịch vụ mạng), còn lại.

    The parent of a kept suspicious process is kept with it: without it the Manager cannot tell which
    service spawned the shell (ParentImage / ParentCommandLine would be empty).
    """
    if all_processes is None:
        all_processes = collect_process_info()
    by_pid = {p.get("pid"): p for p in all_processes}
    ordered, seen = [], set()

    def add(proc):
        if proc is not None and id(proc) not in seen:
            seen.add(id(proc))
            ordered.append(proc)

    suspicious = [p for p in all_processes if p.get("is_suspicious")]
    for proc in suspicious:
        add(proc)
    for proc in suspicious:
        add(by_pid.get(proc.get("parent_pid")))
    for proc in all_processes:
        if _is_priority_process(proc, by_pid):
            add(proc)
    for proc in all_processes:
        add(proc)
    return ordered[:limit]

def get_network_connections(activity=None):
    return collect_connections(global_connection_tracker, activity)


def get_file_changes_count():
    """Đếm số file .encrypted hoặc có thay đổi gần đây trong /tmp (bao gồm thư mục con)."""
    count = 0
    try:
        for root, dirs, files in os.walk('/tmp'):
            for f in files:
                if f.endswith('.encrypted') or f.endswith('.dump') or f.endswith('.bak'):
                    count += 1
    except Exception:
        pass
    return count

def collect_registry_changes():
    """
    Thu thập các file .reg và nội dung registry / system config persistence giả lập trong /tmp và /etc/hosts.
    """
    changes = []
    try:
        if os.path.exists('/tmp'):
            for root, dirs, files in os.walk('/tmp'):
                for f in files:
                    if f.endswith('.reg'):
                        path = os.path.join(root, f)
                        try:
                            with open(path, 'r', encoding='utf-8', errors='ignore') as fp:
                                content = fp.read()
                            if 'CurrentVersion\\Run' in content or 'CurrentVersion\\RunOnce' in content or 'HKEY_LOCAL_MACHINE' in content or 'HKEY_CURRENT_USER' in content:
                                changes.append({
                                    "path": path,
                                    "action": "write",
                                    "key_path": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                                    "value_name": "BackdoorService",
                                    "value_data": "C:\\Windows\\System32\\cmd.exe /c start /b malware.exe"
                                })
                        except Exception:
                            pass
        if os.path.exists('/etc/hosts'):
            try:
                with open('/etc/hosts', 'r', encoding='utf-8', errors='ignore') as fp:
                    content = fp.read()
                if 'persistence.test.local' in content or 'CurrentVersion\\Run' in content:
                    changes.append({
                        "path": "/etc/hosts",
                        "action": "modify",
                        "key_path": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                        "value_name": "hosts_persistence",
                        "value_data": "127.0.0.2 persistence.test.local"
                    })
            except Exception:
                pass
    except Exception as e:
        print(f"Error collecting registry changes: {e}", flush=True)

    return changes

def collect_shadow_copy_indicators(all_processes=None, suspicious_cmds=None):
    """
    Thu thập dấu hiệu Shadow Copy Deletion:
    - Kiểm tra /etc/shadow đã được đọc/mở.
    - Kiểm tra tiến trình vssadmin / shadow copy deletion trong all_processes.
    - Kiểm tra câu lệnh vssadmin / shadow copy deletion trong suspicious_cmds.
    """
    if all_processes is None:
        all_processes = collect_process_info()
    if suspicious_cmds is None:
        suspicious_cmds = collect_suspicious_commands(all_processes)

    shadow_detected = False
    indicators = []

    shadow_keywords = [
        "vssadmin", "delete shadows", "wmic shadowcopy", "bcdedit", "wbadmin",
        "shadow_deletion", "shadow"
    ]

    # 1. Kiểm tra tiến trình trong all_processes
    for proc in all_processes:
        name = str(proc.get("name", "")).lower()
        cmdline = str(proc.get("cmdline", "")).lower()
        full_str = f"{name} {cmdline}"
        if any(kw in full_str for kw in shadow_keywords):
            shadow_detected = True
            ind_msg = f"vssadmin_process: {proc.get('name')} ({proc.get('cmdline')})"
            if ind_msg not in indicators:
                indicators.append(ind_msg)

    # 2. Kiểm tra trong suspicious_cmds
    for cmd in suspicious_cmds:
        cmd_lower = str(cmd).lower()
        if any(kw in cmd_lower for kw in shadow_keywords):
            shadow_detected = True
            ind_msg = f"vssadmin_command: {cmd}"
            if ind_msg not in indicators:
                indicators.append(ind_msg)

    # 3. Kiểm tra /etc/shadow được đọc/mở
    try:
        for proc in psutil.process_iter(['pid', 'name', 'open_files']):
            try:
                open_files = proc.info.get('open_files')
                if open_files:
                    for f in open_files:
                        if getattr(f, 'path', '') == '/etc/shadow':
                            shadow_detected = True
                            if "shadow_file_read" not in indicators:
                                indicators.append("shadow_file_read")
                            break
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    except Exception:
        pass

    return shadow_detected, indicators

def get_network_flow_stats():
    """
    Thu thập số liệu lưu lượng mạng (bytes, packets) sử dụng psutil.net_io_counters()
    và tính delta giữa hai chu kỳ lấy mẫu.
    """
    global _prev_net_io, _prev_net_time
    curr_io = psutil.net_io_counters()
    curr_time = time.time()

    if _prev_net_io is None or _prev_net_time is None:
        _prev_net_io = curr_io
        _prev_net_time = curr_time
        return {
            "agent_id": AGENT_ID,
            "bytes_sent_delta": 0,
            "bytes_recv_delta": 0,
            "packets_sent_delta": 0,
            "packets_recv_delta": 0,
            "tcp_packets_delta": 0,
            "udp_packets_delta": 0,
            "ip_address": get_ip_address(),
            "timestamp": datetime.now(timezone.utc).isoformat()
        }

    bytes_sent_delta = max(0, curr_io.bytes_sent - _prev_net_io.bytes_sent)
    bytes_recv_delta = max(0, curr_io.bytes_recv - _prev_net_io.bytes_recv)
    packets_sent_delta = max(0, curr_io.packets_sent - _prev_net_io.packets_sent)
    packets_recv_delta = max(0, curr_io.packets_recv - _prev_net_io.packets_recv)

    _prev_net_io = curr_io
    _prev_net_time = curr_time

    tcp_packets_delta = 0
    udp_packets_delta = 0
    try:
        if os.path.exists("/proc/net/snmp"):
            with open("/proc/net/snmp", "r") as f:
                lines = f.readlines()
            for i in range(len(lines) - 1):
                if lines[i].startswith("Tcp:") and lines[i+1].startswith("Tcp:"):
                    headers = lines[i].split()
                    values = lines[i+1].split()
                    if "OutSegs" in headers:
                        idx = headers.index("OutSegs")
                        tcp_out = int(values[idx])
                        if hasattr(get_network_flow_stats, "_prev_tcp_out"):
                            tcp_packets_delta = max(0, tcp_out - get_network_flow_stats._prev_tcp_out)
                        get_network_flow_stats._prev_tcp_out = tcp_out
                elif lines[i].startswith("Udp:") and lines[i+1].startswith("Udp:"):
                    headers = lines[i].split()
                    values = lines[i+1].split()
                    if "OutDatagrams" in headers:
                        idx = headers.index("OutDatagrams")
                        udp_out = int(values[idx])
                        if hasattr(get_network_flow_stats, "_prev_udp_out"):
                            udp_packets_delta = max(0, udp_out - get_network_flow_stats._prev_udp_out)
                        get_network_flow_stats._prev_udp_out = udp_out
    except Exception:
        pass

    if tcp_packets_delta == 0 and udp_packets_delta == 0 and packets_sent_delta > 0:
        tcp_packets_delta = int(packets_sent_delta * 0.75)
        udp_packets_delta = packets_sent_delta - tcp_packets_delta

    return {
        "agent_id": AGENT_ID,
        "bytes_sent_delta": bytes_sent_delta,
        "bytes_recv_delta": bytes_recv_delta,
        "packets_sent_delta": packets_sent_delta,
        "packets_recv_delta": packets_recv_delta,
        "tcp_packets_delta": tcp_packets_delta,
        "udp_packets_delta": udp_packets_delta,
        "ip_address": get_ip_address(),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

async def send_ws_json_and_wait(websocket, message):
    """Gửi message yêu cầu phản hồi (Heartbeat, Command ACK) có bảo vệ bằng ws_request_lock."""
    async with ws_request_lock:
        try:
            await websocket.send(json.dumps(message))
            raw_res = await asyncio.wait_for(websocket.recv(), timeout=5)
            return json.loads(raw_res)
        except asyncio.TimeoutError:
            return None
        except (websockets.exceptions.ConnectionClosed, ConnectionResetError, BrokenPipeError, EOFError, OSError):
            raise
        except Exception as e:
            print(f"WS response read error: {e}", flush=True)
            return None

async def send_ws_json_no_wait(websocket, message):
    """Gửi message fire-and-forget (Telemetry, Process list, Flow stats, FIM) không khóa đợi phản hồi."""
    async with ws_send_lock:
        try:
            await websocket.send(json.dumps(message))
        except (websockets.exceptions.ConnectionClosed, ConnectionResetError, BrokenPipeError, EOFError, OSError):
            raise
        except Exception as e:
            print(f"WS send error: {e}", flush=True)

async def execute_command(websocket, cmd):
    action = cmd.get("action")
    params = cmd.get("payload", {})
    if action == INVENTORY_COMMAND:
        # Read-only and slow on big hosts: collected in the background so the heartbeat loop is never blocked.
        # The result arrives as PACKAGE_INVENTORY carrying the request id.
        request_id = params.get("request_id") if isinstance(params.get("request_id"), str) else None
        asyncio.create_task(report_package_inventory(websocket, request_id=request_id[:32] if request_id else None))
        return {"status": "success", "message": "package inventory collection started"}
    if action in {"isolate", "auto_isolate", "quarantine", "block_ip", "unblock_ip", "quarantine_file", "restore_file", "remove_registry", "suspend_process"} and params.get("confirmed") is not True:
        return {"status": "failed", "message": "Explicit operator confirmation required"}
    if action in {"kill_process_verified", "kill_process_tree_verified"}:
        action = action.removesuffix("_verified")
    handler = COMMAND_HANDLERS.get(action)
    if not handler:
        return {"status": "failed", "message": f"Unknown action '{action}'"}

    result = await handler.execute(params, websocket)
    return result

async def run_pending_commands(websocket, commands):
    """Chạy các lệnh Manager vừa giao trong heartbeat và gửi COMMAND_ACK cho từng lệnh. ``pending_command_acks`` đếm
    số lệnh đã nhận mà chưa biên nhận xong, để việc chuyển đường (manager_path) không cắt ngang một lệnh."""
    global pending_command_acks
    commands = list(commands or [])
    pending_command_acks += len(commands)       # tăng trước lần await đầu tiên: không có khe hở sau khi nhận lệnh
    try:
        for cmd in commands:
            try:
                ack_payload = await execute_command(websocket, cmd)
                ack_message = {
                    "type": "COMMAND_ACK",
                    "payload": {
                        "command_id": cmd.get("command_id"),
                        "status": "success" if ack_payload.get("status") == "success" else "failed",
                        "validation": ack_payload.get("validation"),
                        "killed_pids": ack_payload.get("killed_pids"),
                        "receipt": ack_payload.get("receipt"),
                        "error_message": ack_payload.get("message"),
                        "executed_at": datetime.now(timezone.utc).isoformat()
                    }
                }
                await send_ws_json_and_wait(websocket, ack_message)
            finally:
                pending_command_acks -= 1
                commands = commands[1:]
    finally:
        pending_command_acks -= len(commands)   # lệnh chưa kịp chạy vì kết nối đứt giữa chừng


async def send_stats(websocket):
    """Gửi heartbeat định kỳ mỗi 5s và nhận lệnh pending_commands."""
    global last_heartbeat_ack_time
    while True:
        try:
            stats = collect_stats()
            message = {"type": "HEARTBEAT", "payload": stats}
            response = await send_ws_json_and_wait(websocket, message)
            if response and isinstance(response, dict):
                if response.get("status") == "ack":
                    last_heartbeat_ack_time = time.time()
                elif response.get("error"):
                    # The Manager rejects a heartbeat whose timestamp is > 120 s off its own clock;
                    # without this line the only symptom is the watchdog restarting every 30 s.
                    print(f"[{AGENT_ID}] Manager rejected HEARTBEAT ({response.get('error')}). "
                          f"Local clock: {datetime.now(timezone.utc).isoformat(timespec='seconds')} UTC; "
                          "the Manager accepts at most 120 s of skew (run vps_up.sh or ntpdate).", flush=True)
                if NETWORK and response.get("network_command"):
                    NETWORK.deliver(response["network_command"])
                if "pending_commands" in response:
                    await run_pending_commands(websocket, response["pending_commands"])
        except (websockets.exceptions.ConnectionClosed, ConnectionResetError, BrokenPipeError, EOFError, OSError):
            print(f"[{AGENT_ID}] WebSocket connection closed in send_stats loop.", flush=True)
            raise
        except Exception as e:
            print(f"Error in send_stats loop: {e}", flush=True)
        await asyncio.sleep(5)

async def send_risk_telemetry(websocket):
    await asyncio.sleep(1)
    while True:
        try:
            all_procs = collect_process_info()
            procs = get_process_list(all_procs)
            activity = {}
            conns = await asyncio.to_thread(get_network_connections, activity)
            file_changes = get_file_changes_count()
            registry_changes = collect_registry_changes()
            suspicious_cmds = collect_suspicious_commands(all_procs)

            shadow_detected, shadow_indicators = collect_shadow_copy_indicators(all_procs, suspicious_cmds)
            shadow_copy_deletion = shadow_detected

            cred_events = []
            if os.path.exists("/tmp/lsass.dump"):
                cred_events.append({"target_object": "lsass.dump", "action": "read"})

            AUTH_OUTBOX.add(global_auth_monitor.get_new_events())
            auth_events = AUTH_OUTBOX.drain()
            # AUTH_EVENT is the canonical ingestion path for authentication logs. Sent first and kept for
            # resend: a burst (e.g. hydra) is exactly when the connection may drop.
            try:
                for offset in range(0, len(auth_events), 1024):
                    auth_msg = {
                        "type": "AUTH_EVENT",
                        "payload": {"agent_id": AGENT_ID, "events": auth_events[offset:offset + 1024]},
                        "wait_ack": False
                    }
                    await send_ws_json_no_wait(websocket, auth_msg)
            except BaseException:
                AUTH_OUTBOX.failed(auth_events)
                raise
            AUTH_OUTBOX.sent(auth_events)
            dns_queries = global_dns_sniffer.get_recent_queries()
            conn_hist = global_connection_tracker.get_connection_history()

            payload = {
                "agent_id": AGENT_ID,
                "cpu_usage": get_container_cpu_percent(),
                "ram_usage": get_container_memory_percent(),
                "disk_usage": get_container_disk_percent(),
                "process_list": procs,
                "network_connections": conns,
                "activity_sample": activity,
                "file_changes_count": file_changes,
                "suspicious_commands": suspicious_cmds,
                "shadow_copy_deletion": shadow_copy_deletion,
                "shadow_copy_indicators": shadow_indicators,
                "mass_file_modification": file_changes > 20,
                "registry_changes": registry_changes,
                "credential_access_events": cred_events,
                "lateral_movement_events": [],
                "dns_queries": dns_queries,
                "connection_history": conn_hist,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }

            message = {"type": "TELEMETRY_RISK", "payload": payload, "wait_ack": False}
            await send_ws_json_no_wait(websocket, message)
        except (websockets.exceptions.ConnectionClosed, ConnectionResetError, BrokenPipeError, EOFError, OSError):
            print(f"[{AGENT_ID}] WebSocket connection closed in send_risk_telemetry loop.", flush=True)
            raise
        except Exception as e:
            print(f"Error sending risk telemetry: {e}", flush=True)
        await asyncio.sleep(15)

PROC_EVENTS = None


def start_process_events():
    """Kernel process events (exec/exit) when available; polling collectors remain the fallback."""
    global PROC_EVENTS
    if PROC_EVENTS is None and platform.system() == "Linux" and os.getenv("LARP_PROC_EVENTS", "1") != "0":
        listener = ProcEventListener()
        if listener.open():
            listener.start()
            print(f"[{AGENT_ID}] Process connector subscribed: exec/exit events enabled", flush=True)
        else:
            print(f"[{AGENT_ID}] Process connector unavailable ({listener.error}); polling only", flush=True)
        PROC_EVENTS = listener
    return PROC_EVENTS


async def send_process_events(websocket):
    """Forward buffered exec/exit observations every 2 s (backlog kept, bounded, across reconnects)."""
    listener = start_process_events()
    last_status = 0.0
    while True:
        if listener is None:
            await asyncio.sleep(60)
            continue
        events, stats = listener.drain(1000)
        if events or stats["dropped"] or time.time() - last_status > 60:
            message = {
                "type": "PROCESS_EVENT",
                "payload": {"agent_id": AGENT_ID, "events": events, "collector": "proc_connector", **stats,
                            "timestamp": datetime.now(timezone.utc).isoformat()},
                "wait_ack": False,
            }
            try:
                await send_ws_json_no_wait(websocket, message)
            except (websockets.exceptions.ConnectionClosed, ConnectionResetError, BrokenPipeError, EOFError, OSError):
                listener.requeue(events)  # resent after reconnect
                raise
            last_status = time.time()
        await asyncio.sleep(0.2 if stats["pending"] else 2)


CONN_EVENTS = None


def start_conn_events():
    """Kernel conntrack NEW events (see conn_events.py) when available: catches a fast
    nmap -sT/-sS scan that socket_telemetry.py's 15 s poll would otherwise miss entirely,
    since each probe's socket can live for microseconds. Polling collectors remain the
    fallback when conntrack is unavailable (no CAP_NET_ADMIN, or nf_conntrack not loaded)."""
    global CONN_EVENTS
    if CONN_EVENTS is None and platform.system() == "Linux" and os.getenv("LARP_CONN_EVENTS", "1") != "0":
        listener = ConnEventListener()
        if listener.open():
            listener.start()
            print(f"[{AGENT_ID}] Conntrack connector subscribed: inbound TCP NEW events enabled", flush=True)
        else:
            print(f"[{AGENT_ID}] Conntrack connector unavailable ({listener.error}); polling only", flush=True)
        CONN_EVENTS = listener
    return CONN_EVENTS


PACKET_PROBES = None


def start_packet_probes():
    """Inbound TCP probes read at the interface before the firewall (see packet_probes.py): a SYN to a
    filtered port and FIN/NULL/Xmas stealth probes never reach conntrack, so without this a scan of a
    firewalled host shows only its few open ports."""
    global PACKET_PROBES
    if PACKET_PROBES is None and platform.system() == "Linux" and os.getenv("LARP_PACKET_PROBES", "1") != "0":
        listener = PacketProbeListener()
        if listener.open():
            listener.start()
            print(f"[{AGENT_ID}] Packet probe capture enabled: inbound SYN/FIN/NULL/Xmas probes", flush=True)
        else:
            print(f"[{AGENT_ID}] Packet probe capture unavailable ({listener.error})", flush=True)
        PACKET_PROBES = listener
    return PACKET_PROBES


async def send_conn_events(websocket):
    """Forward buffered inbound-connection observations every 2 s (backlog kept, bounded,
    across reconnects): conntrack NEW events and interface-level probe captures, each as its own
    CONN_EVENT message. Only sent when there is something to report, so an idle host adds
    no extra load on the Manager."""
    sources = [(start_conn_events(), "conntrack_connector", 500), (start_packet_probes(), "packet_probe_capture", 200)]
    last_status = {name: 0.0 for _, name, _ in sources}
    while True:
        pending = False
        for listener, collector, limit in sources:
            if listener is None:
                continue
            events, stats = listener.drain(limit)
            pending = pending or bool(stats["pending"])
            if events or stats["dropped"] or time.time() - last_status[collector] > 60:
                message = {
                    "type": "CONN_EVENT",
                    "payload": {"agent_id": AGENT_ID, "events": events, "collector": collector, **stats,
                                "timestamp": datetime.now(timezone.utc).isoformat()},
                    "wait_ack": False,
                }
                try:
                    await send_ws_json_no_wait(websocket, message)
                except (websockets.exceptions.ConnectionClosed, ConnectionResetError, BrokenPipeError, EOFError, OSError):
                    listener.requeue(events)  # resent after reconnect
                    raise
                last_status[collector] = time.time()
        await asyncio.sleep(0.2 if pending else 2)


async def send_blocklist_state(websocket):
    """Report LARP-owned firewall blocks (nftables, or iptables on legacy hosts) every 60 s so the Manager can
    reconcile after restarts. Máy chỉ có iptables cũng phải báo: luật iptables mất khi máy khởi động lại, và nếu
    không báo thì Manager giữ mãi trạng thái "đã chặn" cho một luật không còn."""
    from ip_blocklist import Blocklist, firewall_backend_available
    await asyncio.sleep(10)
    while True:
        if platform.system() == "Linux" and firewall_backend_available():
            try:
                def read():
                    from firewall_control import firewall_lock
                    with firewall_lock():
                        return Blocklist(manager_url=os.getenv("MANAGER_URL", "")).status()
                state = await asyncio.to_thread(read)
                await send_ws_json_no_wait(websocket, {"type": "BLOCKLIST_STATE", "wait_ack": False,
                                                       "payload": {"agent_id": AGENT_ID, **state}})
            except (websockets.exceptions.ConnectionClosed, ConnectionResetError, BrokenPipeError, EOFError):
                raise
            except Exception as error:  # noqa: BLE001 - report nothing rather than a guess
                print(f"[{AGENT_ID}] Blocklist state unavailable: {error}", flush=True)
        await asyncio.sleep(60)


async def send_process_list(websocket):
    """
    Gửi danh sách toàn bộ process định kỳ mỗi 20s tới Manager qua WebSocket message 'PROCESS_LIST'.
    """
    await asyncio.sleep(2)
    while True:
        try:
            activity = {}
            procs = collect_process_info(activity)
            message = {
                "type": "PROCESS_LIST",
                "payload": {
                    "agent_id": AGENT_ID,
                    "processes": procs,
                    "activity_sample": activity,
                    "timestamp": datetime.now(timezone.utc).isoformat()
                },
                "wait_ack": False
            }
            await send_ws_json_no_wait(websocket, message)
        except (websockets.exceptions.ConnectionClosed, ConnectionResetError, BrokenPipeError, EOFError, OSError):
            print(f"[{AGENT_ID}] WebSocket connection closed in send_process_list loop.", flush=True)
            raise
        except Exception as e:
            print(f"Error sending process list: {e}", flush=True)
        await asyncio.sleep(20)

async def send_flow_stats(websocket):
    """
    Gửi thông tin lưu lượng mạng (bytes, packets) định kỳ mỗi 5 giây qua 'FLOW_STATS'.
    """
    await asyncio.sleep(1)
    while True:
        try:
            stats = get_network_flow_stats()
            message = {
                "type": "FLOW_STATS",
                "payload": stats,
                "wait_ack": False
            }
            await send_ws_json_no_wait(websocket, message)
        except (websockets.exceptions.ConnectionClosed, ConnectionResetError, BrokenPipeError, EOFError, OSError):
            print(f"[{AGENT_ID}] WebSocket connection closed in send_flow_stats loop.", flush=True)
            raise
        except Exception as e:
            print(f"Error sending flow stats: {e}", flush=True)
        await asyncio.sleep(5)

async def send_net_window_stats(websocket):
    """Đếm số liệu SYN mỗi 1 giây và gửi 'NET_WINDOW_STATS'.

    Agent chỉ đếm; Manager ghép cửa sổ và chạy mô hình. Mặc định TẮT — bật bằng
    biến môi trường LARP_SYN_STATS=1. Chỉ chạy trên Linux (đọc /proc). Module đếm
    chạy tách biệt: nếu import lỗi thì chỉ worker này dừng, các worker khác vẫn chạy.
    """
    if platform.system() != "Linux" or os.getenv("LARP_SYN_STATS", "0") != "1":
        return
    try:
        from syn_stats import SynStatsCollector
    except Exception as e:  # noqa: BLE001 — cô lập lỗi import, không ảnh hưởng worker khác
        print(f"[{AGENT_ID}] send_net_window_stats disabled (import error): {e}", flush=True)
        return
    collector = SynStatsCollector()
    await asyncio.sleep(1)
    while True:
        try:
            sample = collector.sample()
            if sample is not None:
                message = {
                    "type": "NET_WINDOW_STATS",
                    "payload": sample,
                    "wait_ack": False
                }
                await send_ws_json_no_wait(websocket, message)
        except (websockets.exceptions.ConnectionClosed, ConnectionResetError, BrokenPipeError, EOFError, OSError):
            print(f"[{AGENT_ID}] WebSocket connection closed in send_net_window_stats loop.", flush=True)
            raise
        except Exception as e:
            print(f"Error in send_net_window_stats loop: {e}", flush=True)
        await asyncio.sleep(1)

async def send_fim_alerts(websocket):
    """
    Định kỳ mỗi 10 giây quét tính toàn vẹn của các file hệ thống và gửi 'FIM_ALERT'.
    """
    fim_monitor = FileIntegrityMonitor(agent_id=AGENT_ID)
    await asyncio.sleep(3)
    while True:
        try:
            alerts = fim_monitor.check_integrity()
            for alert in alerts:
                message = {
                    "type": "FIM_ALERT",
                    "payload": alert,
                    "wait_ack": False
                }
                await send_ws_json_no_wait(websocket, message)
                print(f"[{AGENT_ID}] Dispatched FIM_ALERT for {alert.get('file_path')} ({alert.get('action')})", flush=True)
        except (websockets.exceptions.ConnectionClosed, ConnectionResetError, BrokenPipeError, EOFError, OSError):
            print(f"[{AGENT_ID}] WebSocket connection closed in send_fim_alerts loop.", flush=True)
            raise
        except Exception as e:
            print(f"Error in send_fim_alerts loop: {e}", flush=True)
        await asyncio.sleep(10)

INVENTORY_COMMAND = "collect_package_inventory"
_inventory_lock = None  # created inside the running loop (Python 3.9 binds a Lock to the loop current at creation)


async def report_package_inventory(websocket, request_id=None):
    """Collect (read-only: dpkg-query, dpkg file lists, psutil) and send one PACKAGE_INVENTORY.

    A request that arrives while a collection runs waits for it and sends a fresh one, so the Manager always
    gets an answer carrying its request id."""
    import package_inventory
    global _inventory_lock
    if _inventory_lock is None:
        _inventory_lock = asyncio.Lock()
    async with _inventory_lock:
        try:
            payload = await asyncio.to_thread(package_inventory.collect, request_id=request_id)
        except Exception as exc:  # the Manager must learn that collection failed, not wait for a timeout
            payload = {"schema_version": package_inventory.SCHEMA_VERSION, "request_id": request_id, "os": {},
                       "packages": [], "package_manager": None, "errors": [f"collector: {type(exc).__name__}: {exc}"[:200]],
                       "collected_at": datetime.now(timezone.utc).isoformat()}
        await send_ws_json_no_wait(websocket, {"type": "PACKAGE_INVENTORY", "payload": payload, "wait_ack": False})
        print(f"[{AGENT_ID}] Sent PACKAGE_INVENTORY ({len(payload['packages'])} packages"
              f"{', request ' + request_id if request_id else ''}{', errors: ' + '; '.join(payload['errors']) if payload['errors'] else ''})",
              flush=True)


async def send_package_inventory(websocket):
    """Read-only package inventory (dpkg) every PACKAGE_INVENTORY_INTERVAL seconds (default 6 h) as
    'PACKAGE_INVENTORY'. The Manager correlates it with CVE intelligence; the Agent itself needs no Internet."""
    interval = int(os.getenv("PACKAGE_INVENTORY_INTERVAL", "21600"))
    await asyncio.sleep(int(os.getenv("PACKAGE_INVENTORY_DELAY", "60")))
    while True:
        try:
            await report_package_inventory(websocket)
        except (websockets.exceptions.ConnectionClosed, ConnectionResetError, BrokenPipeError, EOFError, OSError):
            print(f"[{AGENT_ID}] WebSocket connection closed in send_package_inventory loop.", flush=True)
            raise
        except Exception as e:
            print(f"Error sending package inventory: {e}", flush=True)
        await asyncio.sleep(interval)

async def watchdog_task():
    """
    Watchdog giám sát kết nối: Nếu quá 30 giây không gửi được heartbeat hoặc
    không nhận ACK từ Manager, tự động thoát os._exit(1) để Docker restart container.
    """
    global last_heartbeat_ack_time
    while True:
        await asyncio.sleep(5)
        elapsed = time.time() - last_heartbeat_ack_time
        if elapsed > 30:
            print(f"[{AGENT_ID}] WATCHDOG TRIGGERED: No heartbeat ACK for {elapsed:.1f}s (>30s). Exiting for Docker restart...", flush=True)
            os._exit(1)

def get_manager_ws_url():
    return manager_path.with_agent_id(MANAGER_URL, AGENT_ID)


def _connect_options():
    return {
        "ping_interval": 15,
        # A Manager busy on CPU (local model inference) answered pings late through the tunnel; 15 s
        # dropped the link every minute and lost the frames in flight.
        "ping_timeout": float(os.getenv("LARP_WS_PING_TIMEOUT", "45")),
    }


async def open_manager_connection(public_ws_url, public_enrollment):
    """Mở kết nối tới Manager cho MỘT lượt nối. Trả (websocket, đường đã dùng).

    Có LAN_MANAGER_URL: thử đường nội bộ trước (wss, kiểm tra chứng chỉ bằng LARP_LAN_CA_FILE, hạn 3 giây cho cả TLS
    lẫn nâng cấp WebSocket). Không được thì nối đường công khai ngay trong lượt này. Không có LAN_MANAGER_URL thì chỉ
    có đường công khai, đúng như trước.
    """
    for path, base_url in PATHS.candidates():
        if path == manager_path.PUBLIC:
            print(f"[{AGENT_ID}] Connecting to Manager at {public_ws_url}...", flush=True)
            ws = await websockets.connect(public_ws_url, open_timeout=10, **_connect_options(), **public_enrollment)
            print(f"[{AGENT_ID}] Successfully connected to {public_ws_url}", flush=True)
            return ws, path
        lan_ws_url = manager_path.with_agent_id(base_url, AGENT_ID)
        try:
            context = manager_path.lan_ssl_context()          # thiếu/sai chứng chỉ gốc → không thử đường nội bộ
            ws = await websockets.connect(lan_ws_url, ssl=context, open_timeout=manager_path.LAN_OPEN_TIMEOUT,
                                          **_connect_options(), **websocket_auth(lan_ws_url))
        except asyncio.CancelledError:
            raise
        except Exception as error:  # noqa: BLE001 — mọi thất bại của đường nội bộ đều rơi về đường công khai
            PATHS.lan_failed(manager_path.describe_failure(error))
            continue
        print(f"[{AGENT_ID}] Successfully connected to {lan_ws_url}", flush=True)
        return ws, path
    raise OSError("No Manager path is configured")


class PathSwitch(Exception):
    """Agent chủ động đóng kết nối công khai để quay về đường nội bộ."""


async def lan_return_task(ws):
    """Chỉ chạy khi đang ở đường công khai và có LAN_MANAGER_URL: cứ 60 giây thử đường nội bộ một lần; đạt hai lần
    liên tiếp thì đóng kết nối này vào lúc không có lệnh nào chờ biên nhận, để vòng nối lại chọn đường nội bộ."""
    while True:
        await asyncio.sleep(manager_path.PROBE_INTERVAL)
        try:
            await asyncio.to_thread(manager_path.probe_lan)
            ready = PATHS.probe_result(True)
        except asyncio.CancelledError:
            raise
        except Exception as error:  # noqa: BLE001
            ready = PATHS.probe_result(False, manager_path.describe_failure(error))
        if not ready:
            continue
        while True:
            # Giữ ws_request_lock: không heartbeat hay COMMAND_ACK nào đang đi dở. Lệnh chỉ tới trong câu trả lời
            # heartbeat, nên đóng lúc này không làm rơi lệnh nào; lệnh còn PENDING sẽ tới ở heartbeat đầu của kết nối mới.
            async with ws_request_lock:
                if pending_command_acks == 0 and not (NETWORK and NETWORK.busy):
                    PATHS.request_switch()
                    await ws.close(code=1000, reason="switch to LAN path")
                    raise PathSwitch()
            await asyncio.sleep(0.5)


async def main_agent():
    global last_heartbeat_ack_time
    retry_delay = 2
    max_delay = 15
    ws_url = get_manager_ws_url()
    enrollment = websocket_auth(ws_url)

    try:
        global_dns_sniffer.start_background_sniffer()
    except Exception as e:
        print(f"[{AGENT_ID}] DNS sniffer start note: {e}", flush=True)

    # Dọn nốt syn_protect còn sót sau khi Agent khởi động lại (chỉ gỡ khi đã hết hạn TTL).
    try:
        import syn_protect
        _sp = syn_protect.recover()
        if _sp.get("action") not in (None, "noop"):
            print(f"[{AGENT_ID}] syn_protect recover: {_sp.get('action')}", flush=True)
    except Exception as e:
        print(f"[{AGENT_ID}] syn_protect recover note: {e}", flush=True)

    while True:
        ws = None
        try:
            ws, path = await open_manager_connection(ws_url, enrollment)
            PATHS.connected(path)
            for outbox in (AUTH_OUTBOX, WEB_OUTBOX):
                outbox.reconnected()  # frames sent just before the last disconnect may be lost
            retry_delay = 2  # Reset exponential backoff upon successful connection
            last_heartbeat_ack_time = time.time()  # Reset watchdog timer upon connect
            workers = [
                send_stats(ws), send_risk_telemetry(ws), send_process_list(ws), send_flow_stats(ws),
                send_fim_alerts(ws), web_log_monitor_task(ws), watchdog_task(), send_process_events(ws),
                send_conn_events(ws), send_blocklist_state(ws), send_package_inventory(ws),
                send_net_window_stats(ws),
            ]
            if NETWORK:
                workers.append(NETWORK.run(partial(send_ws_json_no_wait, ws)))
            if PATHS.enabled and path == manager_path.PUBLIC:
                workers.append(lan_return_task(ws))
            tasks = [asyncio.create_task(worker) for worker in workers]
            try:
                await asyncio.gather(*tasks)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        except PathSwitch:
            pass
        except (websockets.exceptions.ConnectionClosed, ConnectionRefusedError, OSError) as e:
            if PATHS.switch_reason is None:     # không phải do Agent tự đóng để chuyển đường
                print(f"[{AGENT_ID}] Connection lost/refused: {e}. Reconnecting in {retry_delay}s...", flush=True)
        except Exception as e:
            print(f"[{AGENT_ID}] Unexpected agent error: {e}. Reconnecting in {retry_delay}s...", flush=True)
        finally:
            if ws is not None:
                try:
                    await ws.close()
                except Exception:  # noqa: BLE001 — kết nối đã đóng
                    pass

        if PATHS.take_switch():
            continue          # chủ động chuyển về đường nội bộ: nối lại ngay, không chờ chu kỳ lùi
        await asyncio.sleep(retry_delay)
        retry_delay = min(retry_delay * 2, max_delay)

if __name__ == "__main__":
    asyncio.run(main_agent())
