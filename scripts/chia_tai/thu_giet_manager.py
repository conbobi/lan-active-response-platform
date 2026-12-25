#!/usr/bin/env python3
"""Bài thử: giết Manager đang giữ Agent trong lúc web gọi 0,1 giây một lần (chế độ chia tải, máy chính).

  scripts/chia_tai/thu_giet_manager.py [--agent metasploitable3-ub1404] [--lan 5] [--url http://127.0.0.1]

Mỗi lần: tìm Manager đang giữ Agent (bảng agent_presence) → gọi /health qua Nginx 0,1 giây một lần → `docker kill`
đúng container đó → đếm yêu cầu lỗi và đo số giây tới khi Agent nối lại vào Manager còn lại (dòng presence đổi
manager_id và heartbeat tươi) → bật lại Manager vừa chết, đợi healthy rồi mới sang lần kế. Chỉ đọc cơ sở dữ liệu.
"""
import argparse
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

ROOT = __import__("pathlib").Path(__file__).resolve().parents[2]


def sh(*cmd, timeout=60):
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout).stdout.strip()


def sql(query):
    return sh("docker", "compose", "exec", "-T", "db", "psql", "-U", "larp", "-d", "larpdb", "-AtX", "-F", "|", "-c", query)


def holder(agent):
    """(manager_id, conn_epoch, heartbeat còn tươi?) của Agent, hoặc (None, None, False)."""
    row = sql("select p.manager_id, p.conn_epoch, (a.last_seen > now() - interval '15 seconds') "
              f"from agent_presence p join agents a on a.id = p.agent_id where p.agent_id = '{agent}'")
    if not row:
        return None, None, False
    manager, epoch, fresh = row.split("|")
    return manager, epoch, fresh == "t"


def health(name):
    cid = sh("docker", "compose", "ps", "-aq", name)
    return sh("docker", "inspect", "--format", "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}", cid) if cid else "none"


class Poller(threading.Thread):
    def __init__(self, url):
        super().__init__(daemon=True)
        self.url, self.stop, self.total, self.errors, self.served = url, False, 0, [], {}
        self.start_at = time.time()

    def run(self):
        while not self.stop:
            began = time.time()
            self.total += 1
            try:
                with urllib.request.urlopen(urllib.request.Request(self.url + "/health", headers={"User-Agent": "larp-acceptance/1.0"}), timeout=5) as response:
                    name = response.headers.get("X-Manager") or "-"
                    self.served[name] = self.served.get(name, 0) + 1
            except urllib.error.HTTPError as error:
                self.errors.append((round(began - self.start_at, 1), error.code))
            except Exception as error:  # noqa: BLE001
                self.errors.append((round(began - self.start_at, 1), type(error).__name__))
            time.sleep(max(0.0, 0.1 - (time.time() - began)))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--agent", default="metasploitable3-ub1404")
    parser.add_argument("--lan", type=int, default=5)
    parser.add_argument("--url", default="http://127.0.0.1")
    parser.add_argument("--cho", type=int, default=120, help="giây tối đa đợi Agent nối lại")
    args = parser.parse_args()
    if "manager2" not in sh("docker", "compose", "config", "--services").split():
        sys.exit("Máy này không ở chế độ chia tải (scripts/chia_tai.sh trang-thai).")
    all_ok = True
    for turn in range(1, args.lan + 1):
        victim, epoch, fresh = holder(args.agent)
        if victim not in ("manager", "manager2") or not fresh:
            sys.exit(f"Lần {turn}: Agent {args.agent} chưa nối (presence: {victim}, tươi: {fresh}) — dừng.")
        other = "manager2" if victim == "manager" else "manager"
        if health(other) != "healthy":
            sys.exit(f"Lần {turn}: Manager còn lại ({other}) không healthy — không giết {victim}.")
        poller = Poller(args.url)
        poller.start()
        time.sleep(3)
        before = poller.total
        killed_at = time.time()
        sh("docker", "kill", sh("docker", "compose", "ps", "-q", victim))
        reconnect = None
        while time.time() - killed_at < args.cho:
            now_holder, now_epoch, now_fresh = holder(args.agent)
            if now_holder == other and now_epoch != epoch and now_fresh:
                reconnect = time.time() - killed_at
                break
            time.sleep(0.5)
        time.sleep(3)
        poller.stop = True
        poller.join(timeout=8)
        errors = [e for e in poller.errors]
        window = f"{errors[0][0] - 3:.1f}–{errors[-1][0] - 3:.1f} s sau khi giết" if errors else "—"
        print(f"Lần {turn}: giết {victim} lúc {time.strftime('%H:%M:%S', time.localtime(killed_at))} | "
              f"yêu cầu web {poller.total} (trước khi giết {before}), lỗi {len(errors)} ({window}) "
              f"{sorted(set(e[1] for e in errors))} | trả lời: {poller.served} | "
              f"Agent nối lại vào {other}: {'%.1f s' % reconnect if reconnect is not None else 'KHÔNG trong %d s' % args.cho}", flush=True)
        all_ok = all_ok and reconnect is not None
        sh("docker", "compose", "up", "-d", "--no-build", victim, timeout=180)
        for _ in range(120):
            if health(victim) == "healthy":
                break
            time.sleep(1)
        print(f"        bật lại {victim}: {health(victim)} sau {time.time() - killed_at:.0f} s kể từ lúc giết", flush=True)
        time.sleep(12)   # để Nginx thấy lại Manager vừa bật (DNS 10 giây) trước lần kế
    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
