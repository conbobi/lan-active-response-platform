#!/usr/bin/env python3
"""Thu dữ liệu có nhãn cho mô hình phát hiện SYN flood (chạy TRÊN máy victim).

Tái dùng đúng bộ đếm /proc của Agent (syn_stats.SynStatsCollector) nên đặc trưng
thu được khớp hệt lúc Manager chạy thật. Script ĐỘC LẬP: không cần Agent đang
chạy, không mở WebSocket, không gọi trang Attack hay lệnh syn_flood của hệ thống.

Mỗi lần chạy = một "phiên" ứng với một kịch bản. Người vận hành tự tạo lưu lượng
tấn công bằng hping3 chạy tay từ MỘT MÁY LAB KHÁC (không cài Agent), song song với
phiên thu. Script lấy mẫu /proc mỗi 1 giây trong `--duration` giây rồi ghi JSONL.

Ví dụ:
  # Trên victim, thu 30s kịch bản SYN giả IP nguồn, lượt huấn luyện 1:
  python3 synflood_collect.py --run run_1_train --scenario syn_spoofed \
      --duration 30 --out /tmp/synflood_dataset.jsonl
  # (song song, trên máy tấn công lab: hping3 ... — xem docs/HUONG_DAN_THU_DU_LIEU_SYN.md)

Cấu hình sysctl (tcp_syncookies, tcp_max_syn_backlog) của máy được ghi vào mỗi
phiên để script huấn luyện lưu lại trong model card — phải thu bằng đúng cấu hình
sysctl của máy sẽ dùng khi demo.
"""

import argparse
import json
import os
import socket
import sys
import time
import uuid

from syn_stats import SynStatsCollector

COLLECTOR_VERSION = "synflood-collect/1"

# 8 kịch bản bắt buộc. label: 1 = có tấn công trong cửa sổ, 0 = lành.
SCENARIOS = {
    "normal":              {"label": 0, "desc": "Truy cập HTTP/dịch vụ bình thường, có khoảng nghỉ"},
    "flash_crowd":         {"label": 0, "desc": "Nhiều client hợp lệ truy cập đồng thời (bắt tay TCP đầy đủ)"},
    "benign_with_errors":  {"label": 0, "desc": "Lưu lượng lành lẫn lỗi tự nhiên (kết nối tới cổng đóng -> RST)"},
    "syn_low_rate":        {"label": 1, "desc": "SYN flood tốc độ thấp, một nguồn, không giả IP"},
    "syn_spoofed":         {"label": 1, "desc": "SYN flood giả IP nguồn (--rand-source)"},
    "syn_nospoof":         {"label": 1, "desc": "SYN flood không giả IP (IP nguồn thật)"},
    "syn_pulsing":         {"label": 1, "desc": "SYN flood ngắt quãng (bật/tắt theo nhịp)"},
    "mixed_attack_benign": {"label": 1, "desc": "SYN flood đồng thời với client HTTP hợp lệ"},
}

VALID_RUNS = ("run_1_train", "run_2_train", "run_3_train", "run_4_holdout")


def _read_int(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return int(handle.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def _sysctl_snapshot():
    """Đọc cấu hình sysctl liên quan SYN (giá trị thật của máy đang thu)."""
    base = "/proc/sys/net/ipv4/"
    keys = ("tcp_syncookies", "tcp_max_syn_backlog", "tcp_synack_retries", "somaxconn")
    snap = {}
    for key in keys:
        val = _read_int(base + key)
        if val is not None:
            snap[key] = val
    # somaxconn nằm ở net.core, không phải net.ipv4
    core = _read_int("/proc/sys/net/core/somaxconn")
    if core is not None:
        snap["somaxconn"] = core
    return snap


def main(argv=None):
    parser = argparse.ArgumentParser(description="Thu dữ liệu có nhãn cho phát hiện SYN flood.")
    parser.add_argument("--run", required=True, choices=VALID_RUNS,
                        help="Lượt chạy: 3 lượt huấn luyện + 1 lượt holdout.")
    parser.add_argument("--scenario", required=True, choices=sorted(SCENARIOS),
                        help="Kịch bản thu (quy định nhãn).")
    parser.add_argument("--duration", type=int, default=30, help="Số giây thu (mặc định 30).")
    parser.add_argument("--out", default="synflood_dataset.jsonl",
                        help="File JSONL để GHI THÊM (append).")
    parser.add_argument("--note", default="", help="Ghi chú tùy chọn (ví dụ lệnh hping3 đã dùng).")
    args = parser.parse_args(argv)

    meta_info = SCENARIOS[args.scenario]
    label = meta_info["label"]
    session_id = "sess_" + uuid.uuid4().hex[:12]
    sysctl = _sysctl_snapshot()

    session_meta = {
        "type": "session",
        "session_id": session_id,
        "run_id": args.run,
        "scenario": args.scenario,
        "label": label,
        "host": socket.gethostname(),
        "kernel": " ".join(os.uname()) if hasattr(os, "uname") else "",
        "sysctl": sysctl,
        "collector_version": COLLECTOR_VERSION,
        "duration_requested": args.duration,
        "note": args.note,
        "started_at": time.time(),
    }

    print("== Thu dữ liệu SYN flood ==")
    print("  Lượt     :", args.run)
    print("  Kịch bản :", args.scenario, "(nhãn %d — %s)" % (label, meta_info["desc"]))
    print("  Thời lượng:", args.duration, "giây | Ghi vào:", args.out)
    print("  sysctl   :", sysctl)
    if label == 1:
        print("  >> HÃY BẮT ĐẦU hping3 TRÊN MÁY TẤN CÔNG LAB NGAY BÂY GIỜ (xem hướng dẫn).")
    print("  Lấy mẫu mỗi 1 giây... (Ctrl+C để dừng sớm)")

    collector = SynStatsCollector()
    collector.sample()  # mẫu đầu chỉ lập mốc delta
    written = 0
    try:
        with open(args.out, "a", encoding="utf-8") as out:
            out.write(json.dumps(session_meta) + "\n")
            deadline = time.time() + args.duration
            while time.time() < deadline:
                time.sleep(1.0)
                sample = collector.sample()
                if sample is None:
                    continue
                record = {"type": "sample", "session_id": session_id}
                record.update(sample)
                out.write(json.dumps(record) + "\n")
                out.flush()
                written += 1
                print("    t=%3d  syn_recv=%-4s passive=%-5s cookies=%-5s drops=%s" % (
                    written,
                    sample.get("syn_recv"),
                    sample.get("passive_opens_delta", "-"),
                    sample.get("syncookies_sent_delta", "-"),
                    sample.get("listen_drops_delta", "-"),
                ), flush=True)
    except KeyboardInterrupt:
        print("\n  (dừng sớm)")

    print("== Xong: ghi %d mẫu cho phiên %s (kịch bản %s, nhãn %d) ==" % (
        written, session_id, args.scenario, label))
    print("   Ước tính số cửa sổ 3s/bước 1s sẽ sinh: ~%d" % max(0, written - 1))
    if written < 5:
        print("   CẢNH BÁO: quá ít mẫu — tăng --duration hoặc kiểm tra lại.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
