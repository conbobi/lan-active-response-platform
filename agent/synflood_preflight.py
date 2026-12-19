#!/usr/bin/env python3
"""Kiểm tra TRƯỚC KHI thu dữ liệu SYN flood — chạy TRÊN máy victim.

CHỈ ĐỌC: không đổi sysctl, không đổi tường lửa, không tạo lưu lượng. In đạt/không
đạt cho từng mục để chắc chắn phiên thu sẽ có dữ liệu dùng được.

Ví dụ:
  python3 synflood_preflight.py --port 80 --out-dir /tmp
"""

import argparse
import os
import shutil
import socket
import sys
import time

from syn_stats import SynStatsCollector, _count_tcp_states, _read_named_counters

OK = "ĐẠT "
BAD = "KHÔNG ĐẠT"
WARN = "LƯU Ý"

# Trạng thái LISTEN trong /proc/net/tcp (hex).
_TCP_LISTEN = "0A"


def _listen_ports(tcp_paths=("/proc/net/tcp", "/proc/net/tcp6")):
    """Tập cổng cục bộ đang LISTEN (đọc /proc/net/tcp*)."""
    ports = set()
    for path in tcp_paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                handle.readline()
                for line in handle:
                    cols = line.split()
                    if len(cols) < 4 or cols[3] != _TCP_LISTEN:
                        continue
                    local = cols[1]
                    if ":" in local:
                        try:
                            ports.add(int(local.rsplit(":", 1)[1], 16))
                        except ValueError:
                            pass
        except OSError:
            continue
    return ports


def _read_int(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return int(handle.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def check_listening(port):
    ports = _listen_ports()
    if port in ports:
        return OK, "Có dịch vụ đang LISTEN ở cổng %d." % port
    sample = ", ".join(str(p) for p in sorted(ports)[:12]) or "(không có)"
    return BAD, "KHÔNG thấy LISTEN ở cổng %d. Cổng đang mở: %s" % (port, sample)


def check_counters():
    """Các counter /proc cần cho đặc trưng có tồn tại không."""
    lines = []
    # /proc/net/tcp phải đọc được (để đếm SYN_RECV).
    tcp_ok = os.path.exists("/proc/net/tcp")
    lines.append((OK if tcp_ok else BAD, "/proc/net/tcp %s" % ("đọc được" if tcp_ok else "THIẾU")))

    snmp = _read_named_counters("/proc/net/snmp", "Tcp", ("PassiveOpens",))
    lines.append((OK if "PassiveOpens" in snmp else WARN,
                  "snmp PassiveOpens %s" % ("có" if "PassiveOpens" in snmp else "thiếu (sẽ bỏ qua đặc trưng này)")))

    wanted = ("SyncookiesSent", "TCPReqQFullDrop", "ListenOverflows", "ListenDrops")
    ext = _read_named_counters("/proc/net/netstat", "TcpExt", wanted)
    present = [k for k in wanted if k in ext]
    missing = [k for k in wanted if k not in ext]
    status = OK if present else WARN
    detail = "netstat TcpExt có: %s" % (", ".join(present) or "(không có)")
    if missing:
        detail += " | thiếu (bỏ qua): %s" % ", ".join(missing)
    lines.append((status, detail))
    # Đạt tổng thể nếu đọc được /proc/net/tcp và có ít nhất một counter hữu ích.
    overall_ok = tcp_ok and (("PassiveOpens" in snmp) or bool(present))
    return overall_ok, lines


def check_sysctl():
    snap = {
        "tcp_syncookies": _read_int("/proc/sys/net/ipv4/tcp_syncookies"),
        "tcp_max_syn_backlog": _read_int("/proc/sys/net/ipv4/tcp_max_syn_backlog"),
        "somaxconn": _read_int("/proc/sys/net/core/somaxconn"),
        "tcp_synack_retries": _read_int("/proc/sys/net/ipv4/tcp_synack_retries"),
    }
    return snap


def check_outdir(out_dir):
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError as e:
        return BAD, "Không tạo được thư mục %s: %s" % (out_dir, e), None
    probe = os.path.join(out_dir, ".synflood_write_test")
    try:
        with open(probe, "w", encoding="utf-8") as handle:
            handle.write("ok")
        os.remove(probe)
    except OSError as e:
        return BAD, "Thư mục %s KHÔNG ghi được: %s" % (out_dir, e), None
    free_mb = None
    try:
        st = os.statvfs(out_dir)
        free_mb = st.f_bavail * st.f_frsize / (1024.0 * 1024.0)
    except OSError:
        pass
    detail = "Ghi được: %s" % out_dir
    if free_mb is not None:
        detail += " | trống ~%.0f MB" % free_mb
    status = OK
    if free_mb is not None and free_mb < 20:
        status = WARN
        detail += " (ít — mỗi lượt thu chỉ vài trăm KB nên vẫn đủ)"
    return status, detail, free_mb


def check_clock():
    now = time.time()
    local = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
    utc = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(now))
    tz = time.strftime("%z (%Z)", time.localtime(now))
    year = time.localtime(now).tm_year
    status = OK if 2024 <= year <= 2100 else WARN
    detail = "Local %s | UTC %s | TZ %s" % (local, utc, tz)
    if status == WARN:
        detail += "  <-- năm %d bất thường, kiểm tra lại đồng hồ" % year
    return status, detail


def _live_syn_recv():
    """Đọc nhanh số socket SYN_RECV hiện tại (ngữ cảnh)."""
    syn, est = _count_tcp_states(("/proc/net/tcp", "/proc/net/tcp6"))
    return syn, est


def main(argv=None):
    parser = argparse.ArgumentParser(description="Kiểm tra trước khi thu dữ liệu SYN flood (chỉ đọc).")
    parser.add_argument("--port", type=int, default=80, help="Cổng dịch vụ sẽ thu (mặc định 80).")
    parser.add_argument("--out-dir", default="/tmp", help="Thư mục sẽ ghi dữ liệu (mặc định /tmp).")
    args = parser.parse_args(argv)

    print("=" * 64)
    print(" KIỂM TRA TRƯỚC KHI THU DỮ LIỆU SYN FLOOD (chỉ đọc) — host:", socket.gethostname())
    print("=" * 64)

    failures = 0

    # 1) Dịch vụ lắng nghe
    status, detail = check_listening(args.port)
    print("[%s] Dịch vụ lắng nghe: %s" % (status, detail))
    if status == BAD:
        failures += 1

    # 2) Counter /proc
    overall, lines = check_counters()
    print("[%s] Counter /proc:" % (OK if overall else BAD))
    for st, d in lines:
        print("        [%s] %s" % (st, d))
    if not overall:
        failures += 1

    # 3) sysctl (thông tin — phải khớp lúc demo)
    snap = check_sysctl()
    print("[%s] sysctl hiện tại (PHẢI dùng đúng cấu hình này lúc demo):" % WARN)
    for k, v in snap.items():
        print("        %-22s = %s" % (k, "(không đọc được)" if v is None else v))
    if snap.get("tcp_syncookies") == 1:
        print("        >> tcp_syncookies=1: khi bị flood, syncookies_sent sẽ tăng (đặc trưng chính).")
    elif snap.get("tcp_syncookies") == 0:
        print("        >> tcp_syncookies=0: khi bị flood, SYN_RECV/drop hàng đợi sẽ tăng.")

    # 4) Thư mục ghi dữ liệu
    status, detail, _ = check_outdir(args.out_dir)
    print("[%s] Thư mục ghi dữ liệu: %s" % (status, detail))
    if status == BAD:
        failures += 1

    # 5) Đồng hồ
    status, detail = check_clock()
    print("[%s] Đồng hồ máy: %s" % (status, detail))

    # Ngữ cảnh: mức SYN_RECV lúc nghỉ
    syn, est = _live_syn_recv()
    print("[%s] Hiện trạng: SYN_RECV=%d, ESTABLISHED=%d (lúc chưa tấn công nên SYN_RECV thường ~0)." % (WARN, syn, est))

    print("-" * 64)
    if failures:
        print("KẾT LUẬN: CÒN %d MỤC CHƯA ĐẠT — sửa trước khi thu dữ liệu." % failures)
        return 1
    print("KẾT LUẬN: Sẵn sàng thu dữ liệu. Nhớ dùng đúng sysctl ở trên khi demo.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
