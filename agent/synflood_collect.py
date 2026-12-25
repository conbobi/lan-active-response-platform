#!/usr/bin/env python3
"""Thu dữ liệu có nhãn cho mô hình phát hiện SYN flood (chạy TRÊN máy victim).

Tái dùng đúng bộ đếm /proc của Agent (syn_stats.SynStatsCollector) nên đặc trưng
thu được khớp hệt lúc Manager chạy thật. Script ĐỘC LẬP: không cần Agent đang
chạy, không mở WebSocket, không gọi trang Attack hay lệnh syn_flood của hệ thống.

Mỗi lần chạy = một "phiên" ứng với một kịch bản. Người vận hành tự tạo lưu lượng
tấn công bằng hping3 chạy tay từ MỘT MÁY LAB KHÁC (không cài Agent), song song với
phiên thu. Script lấy mẫu /proc mỗi 1 giây trong `--duration` giây rồi ghi JSONL.

Dùng trực tiếp (một kịch bản) hoặc qua synflood_run.py (dẫn cả lượt 8 kịch bản).

Ví dụ:
  python3 synflood_collect.py --run run_1_train --scenario syn_spoofed \
      --duration 30 --out /var/lib/larp-agent/synflood/synflood_dataset.jsonl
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

# Thư mục dữ liệu BỀN (không dùng /tmp — /tmp mất khi reboot/dọn dẹp).
# Mặc định là thư mục hệ thống (Agent chạy bằng root ghi được). Khi thu dữ liệu
# bằng user thường không ghi được chỗ này, ensure_dataset_dir() tự chuyển sang
# thư mục dữ liệu của người dùng (vẫn bền, không phải /tmp).
DEFAULT_DATASET = "/var/lib/larp-agent/synflood/synflood_dataset.jsonl"


def _user_fallback_dataset():
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "larp-agent", "synflood", "synflood_dataset.jsonl")


def ensure_dataset_dir(out_path):
    """Bảo đảm thư mục chứa out_path tồn tại và ghi được.

    - Nếu out_path là đường dẫn MẶC ĐỊNH hệ thống mà không tạo/ghi được (chạy
      không phải root), tự chuyển sang thư mục dữ liệu của người dùng.
    - Nếu người dùng tự chỉ --out tới nơi không ghi được, báo lỗi rõ (không
      âm thầm đổi chỗ).
    Trả về đường dẫn out THỰC TẾ sẽ ghi (có thể đã đổi).
    """
    out_dir = os.path.dirname(out_path)
    try:
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
            if not os.access(out_dir, os.W_OK):
                raise PermissionError(13, "Permission denied", out_dir)
        return out_path
    except OSError:
        if out_path == DEFAULT_DATASET:
            fb = _user_fallback_dataset()
            os.makedirs(os.path.dirname(fb), exist_ok=True)
            return fb
        raise


def _read_int(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return int(handle.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None


def sysctl_snapshot():
    """Đọc cấu hình sysctl liên quan SYN (giá trị thật của máy đang thu)."""
    base = "/proc/sys/net/ipv4/"
    snap = {}
    for key in ("tcp_syncookies", "tcp_max_syn_backlog", "tcp_synack_retries"):
        val = _read_int(base + key)
        if val is not None:
            snap[key] = val
    core = _read_int("/proc/sys/net/core/somaxconn")
    if core is not None:
        snap["somaxconn"] = core
    return snap


# Giữ tên cũ để tương thích (script huấn luyện/test có thể dùng).
_sysctl_snapshot = sysctl_snapshot


def collect_session(run_id, scenario, duration, out_path, note="", tick_cb=None):
    """Thu một phiên: ghi session meta + các mẫu vào out_path (append).

    tick_cb(n_samples, remaining_seconds, sample) được gọi sau mỗi mẫu (tùy chọn).
    Trả về dict tóm tắt để bên gọi kiểm tra chất lượng.
    """
    if scenario not in SCENARIOS:
        raise ValueError("Kịch bản không hợp lệ: %s" % scenario)
    label = SCENARIOS[scenario]["label"]
    session_id = "sess_" + uuid.uuid4().hex[:12]
    sysctl = sysctl_snapshot()
    session_meta = {
        "type": "session", "session_id": session_id, "run_id": run_id,
        "scenario": scenario, "label": label, "host": socket.gethostname(),
        "kernel": " ".join(os.uname()) if hasattr(os, "uname") else "",
        "sysctl": sysctl, "collector_version": COLLECTOR_VERSION,
        "duration_requested": duration, "note": note, "started_at": time.time(),
    }

    collector = SynStatsCollector()
    collector.sample()  # mẫu đầu chỉ lập mốc delta
    written = 0
    syn_recv_max = 0
    syncookies_total = 0
    passive_total = 0
    drops_total = 0
    with open(out_path, "a", encoding="utf-8") as out:
        out.write(json.dumps(session_meta) + "\n")
        out.flush()
        deadline = time.time() + duration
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
            syn_recv_max = max(syn_recv_max, int(sample.get("syn_recv", 0) or 0))
            syncookies_total += int(sample.get("syncookies_sent_delta", 0) or 0)
            passive_total += int(sample.get("passive_opens_delta", 0) or 0)
            drops_total += int(sample.get("listen_drops_delta", 0) or 0)
            if tick_cb is not None:
                remaining = max(0, int(round(deadline - time.time())))
                tick_cb(written, remaining, sample)
    return {
        "session_id": session_id, "scenario": scenario, "label": label,
        "n_samples": written, "n_windows": max(0, written - 1),
        "syn_recv_max": syn_recv_max, "syncookies_total": syncookies_total,
        "passive_total": passive_total, "drops_total": drops_total, "sysctl": sysctl,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Thu dữ liệu có nhãn cho phát hiện SYN flood.")
    parser.add_argument("--run", required=True, choices=VALID_RUNS)
    parser.add_argument("--scenario", required=True, choices=sorted(SCENARIOS))
    parser.add_argument("--duration", type=int, default=30, help="Số giây thu (mặc định 30).")
    parser.add_argument("--out", default=DEFAULT_DATASET, help="File JSONL để GHI THÊM.")
    parser.add_argument("--note", default="", help="Ghi chú (ví dụ lệnh hping3 đã dùng).")
    args = parser.parse_args(argv)

    args.out = ensure_dataset_dir(args.out)

    info = SCENARIOS[args.scenario]
    print("== Thu dữ liệu SYN flood ==")
    print("  Lượt     :", args.run)
    print("  Kịch bản :", args.scenario, "(nhãn %d — %s)" % (info["label"], info["desc"]))
    print("  Thời lượng:", args.duration, "giây | Ghi vào:", args.out)
    print("  sysctl   :", sysctl_snapshot())
    if info["label"] == 1:
        print("  >> HÃY BẮT ĐẦU hping3 TRÊN MÁY TẤN CÔNG LAB NGAY (xem docs/van-hanh/HUONG_DAN_THU_DU_LIEU_SYN.md).")
    print("  Lấy mẫu mỗi 1 giây... (Ctrl+C để dừng sớm)")

    def tick(n, remaining, sample):
        print("    t=%3d (còn %2ds)  syn_recv=%-4s cookies=%-5s drops=%s" % (
            n, remaining, sample.get("syn_recv"),
            sample.get("syncookies_sent_delta", "-"), sample.get("listen_drops_delta", "-")), flush=True)

    try:
        summary = collect_session(args.run, args.scenario, args.duration, args.out, args.note, tick_cb=tick)
    except KeyboardInterrupt:
        print("\n  (dừng sớm)")
        return 0
    print("== Xong: %d mẫu (~%d cửa sổ) cho phiên %s ==" % (
        summary["n_samples"], summary["n_windows"], summary["session_id"]))
    if summary["n_samples"] < 5:
        print("   CẢNH BÁO: quá ít mẫu — tăng --duration.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
