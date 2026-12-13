"""Báo động giả inc_1417ec3dc5e0 (13/12/2026 13:55:36): cron.daily → logrotate → postrotate của apache.

Cây tiến trình dưới đây chép đúng từ process_instances của máy metasploitable3-ub1404 (PID, tên, exe, lệnh,
euid 0). Đó là tác vụ bảo trì hằng ngày, không có web shell: luật web_compromise_chain không được tạo sự cố.
Đồng thời một web server thật sinh shell nối lệnh vẫn phải bị bắt.
"""
import time

import pytest

from app.services.ai.chain_report import suspicious_files
from app.websocket import agent_ws
from test_http_response_assist import lab  # noqa: F401  (fixture re-export)
from test_web_compromise_chain import chain_incidents, send

T = round(time.time() - 120, 2)


def proc(pid, ppid, name, exe, cmdline, dt=0.0, euid=0):
    return {"pid": pid, "parent_pid": ppid, "process_start_time": round(T + dt, 2), "name": name, "exe": exe,
            "cmdline": cmdline, "uid": euid, "euid": euid}


CRON = proc(5939, 5506, "logrotate", "/bin/dash", "/bin/sh /etc/cron.daily/logrotate")
LOGROTATE = proc(5944, 5939, "logrotate", "/usr/sbin/logrotate", "/usr/sbin/logrotate /etc/logrotate.conf", 0.01)
POSTROTATE = proc(5948, 5944, "sh", "/bin/dash",
                  "sh -c \n if /etc/init.d/apache2 status > /dev/null ; then \\\n /etc/init.d/apache2 reload > /dev/null; "
                  "\\\n fi;\n logrotate_script /var/log/apache2/*.log ", 0.25)
INIT = proc(5955, 5948, "apache2", "/bin/dash", "/bin/sh /etc/init.d/apache2 reload", 0.26)
LOGROTATE_TREE = [
    (CRON, None), (LOGROTATE, CRON), (POSTROTATE, LOGROTATE), (INIT, POSTROTATE),
    (proc(5957, 5955, "run-parts", "/bin/run-parts", "run-parts --lsbsysinit --list /lib/lsb/init-functions.d", 0.26), INIT),
    (proc(5960, 5955, "mktemp", "/bin/mktemp", "mktemp", 0.27), INIT),
    (proc(5961, 5955, "apache2ctl", "/bin/dash", "/bin/sh /usr/sbin/apache2ctl configtest", 0.27), INIT),
    (proc(5963, 5961, "apache2", "/usr/sbin/apache2", "/usr/sbin/apache2 -t", 0.28), None),
    (proc(5964, 5955, "rm", "/bin/rm", "rm -f /tmp/tmp.poKdJDaevB", 0.3), INIT),
    (proc(5966, 5955, "apache2ctl", "/bin/dash", "/bin/sh /usr/sbin/apache2ctl graceful", 0.3), INIT),
    (proc(5969, 5966, "apache2", "/usr/sbin/apache2", "/usr/sbin/apache2 -k graceful", 0.32), None),
]


def exec_events(tree):
    return [{"event": "exec", "observed_at": p["process_start_time"], **p, **({"parent": parent} if parent else {})}
            for p, parent in tree]


@pytest.mark.asyncio
async def test_daily_logrotate_apache_reload_is_not_a_web_compromise(lab):
    _, factory = lab
    await send(factory, agent_ws._handle_process_event, {"available": True, "events": exec_events(LOGROTATE_TREE)})
    assert await chain_incidents(factory) == []


@pytest.mark.asyncio
async def test_real_web_server_spawning_chained_shell_is_still_detected(lab):
    _, factory = lab
    apache = proc(1200, 1, "apache2", "/usr/sbin/apache2", "/usr/sbin/apache2 -k start", -300, euid=33)
    shell = proc(6100, 1200, "sh", "/bin/dash", "sh -c id; uname -a", 1.0, euid=33)
    child = proc(6101, 6100, "uname", "/bin/uname", "uname -a", 1.05, euid=33)
    await send(factory, agent_ws._handle_process_event, {"available": True, "events": exec_events(
        [(apache, None), (shell, apache), (child, shell)])})
    [incident] = await chain_incidents(factory)
    stage = next(c for c in incident.detection_evidence["chain"]["conditions"] if c["id"] == "web_spawned_shell")
    assert stage["status"] == "OBSERVED"
    assert "apache2 (PID 1200) → sh (PID 6100)" in stage["detail"]


def _tree(*rows):
    return {"process_tree": [{"id": f"p{i}", "pid": pid, "exe": exe, "cmdline": cmd} for i, (pid, exe, cmd) in enumerate(rows)]}


def test_removing_or_creating_a_temp_file_is_not_executing_it():
    [entry] = suspicious_files(_tree((5964, "/bin/rm", "rm -f /tmp/tmp.poKdJDaevB"),
                                     (5970, "/bin/chmod", "chmod +x /tmp/tmp.poKdJDaevB")))
    assert entry["executed_by"] == []
    assert entry["mentioned_by"] == [5964, 5970]


@pytest.mark.parametrize("exe,cmdline", [
    ("/usr/bin/python3.13", "python3 /tmp/uploads/backdoor.py"),
    ("/usr/bin/python3.13", "python3 -u /tmp/uploads/backdoor.py"),
    ("/bin/dash", "/bin/sh -c /tmp/uploads/backdoor.py"),
    ("/bin/bash", "bash /tmp/uploads/backdoor.py"),
    ("/tmp/uploads/backdoor.py", "/tmp/uploads/backdoor.py --listen"),
])
def test_running_a_temp_file_is_still_execution(exe, cmdline):
    [entry] = suspicious_files(_tree((7000, exe, cmdline)))
    assert entry["executed_by"] == [7000]
