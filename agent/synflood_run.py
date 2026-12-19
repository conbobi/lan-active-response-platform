#!/usr/bin/env python3
"""Dẫn từng bước MỘT LƯỢT thu dữ liệu SYN flood (đủ 8 kịch bản) — chạy TRÊN victim.

Bọc quanh synflood_collect.collect_session. Script KHÔNG tự chạy lệnh tấn công:
nó chỉ IN câu lệnh để bạn tự gõ trên máy tấn công/khách, chờ bạn nhấn Enter, rồi
mới ghi + gắn nhãn, đếm ngược, và cho làm lại riêng từng kịch bản.

Ví dụ:
  python3 synflood_run.py --run run_1_train --victim-ip 192.168.0.135 --port 80
"""

import argparse
import os
import sys
import tempfile
import time

from synflood_collect import DEFAULT_DATASET, SCENARIOS, VALID_RUNS, collect_session

# Thứ tự: 3 kịch bản lành TRƯỚC (lập mốc baseline) rồi 5 kịch bản tấn công.
SCENARIO_ORDER = [
    "normal", "flash_crowd", "benign_with_errors",
    "syn_low_rate", "syn_spoofed", "syn_nospoof", "syn_pulsing", "mixed_attack_benign",
]

REST_SECONDS = 8  # nghỉ giữa hai kịch bản để counter về nền


def attacker_command(scenario, victim, port, duration):
    """Câu lệnh người vận hành tự gõ trên MÁY TẤN CÔNG/KHÁCH (script không chạy)."""
    v, p, d = victim, port, duration
    cmds = {
        "normal": "for i in $(seq 1 %d); do curl -s -o /dev/null http://%s:%d/; sleep 1; done" % (d, v, p),
        "flash_crowd": "ab -n 4000 -c 60 http://%s:%d/" % (v, p),
        "benign_with_errors": ("for i in $(seq 1 %d); do curl -s -o /dev/null http://%s:%d/; "
                               "curl -s -o /dev/null --max-time 1 http://%s:81/; sleep 1; done" % (d, v, p, v)),
        "syn_low_rate": "sudo timeout %d hping3 -S -p %d -i u2500 %s" % (d, p, v),
        "syn_spoofed": "sudo timeout %d hping3 -S -p %d --rand-source -i u660 %s" % (d, p, v),
        "syn_nospoof": "sudo timeout %d hping3 -S -p %d -i u400 %s" % (d, p, v),
        "syn_pulsing": "for i in 1 2 3 4; do sudo timeout 4 hping3 -S -p %d --rand-source -i u400 %s; sleep 3; done" % (p, v),
        "mixed_attack_benign": ("sudo timeout %d hping3 -S -p %d --rand-source -i u450 %s & "
                                "ab -n 4000 -c 40 http://%s:%d/; wait" % (d, p, v, v, p)),
    }
    return cmds[scenario]


def _append_file(src, dst):
    with open(src, "r", encoding="utf-8") as s, open(dst, "a", encoding="utf-8") as d:
        d.write(s.read())


def _countdown_tick(n, remaining, sample):
    tail = ""
    if remaining <= 3:
        tail = "  <-- sắp xong, chuẩn bị DỪNG lệnh bên kia"
    print("    t=%3d  còn %2ds  syn_recv=%-4s cookies=%-6s drops=%-4s%s" % (
        n, remaining, sample.get("syn_recv"), sample.get("syncookies_sent_delta", "-"),
        sample.get("listen_drops_delta", "-"), tail), flush=True)


def run_one_scenario(run_full, scenario, victim, port, duration, out_path, baseline):
    """Dẫn thu một kịch bản; trả về summary (đã gộp vào out_path) hoặc None nếu bỏ."""
    info = SCENARIOS[scenario]
    label = info["label"]
    while True:
        print("\n" + "-" * 66)
        print("KỊCH BẢN: %s  (nhãn %d — %s)" % (scenario, label, info["desc"]))
        print("Thời lượng thu: %d giây." % duration)
        if label == 1:
            print("Trên MÁY TẤN CÔNG, chuẩn bị gõ (ĐỪNG chạy vội):")
        else:
            print("Trên MÁY KHÁCH, chuẩn bị gõ (ĐỪNG chạy vội):")
        print("    " + attacker_command(scenario, victim, port, duration))
        ans = input(">> Nhấn Enter khi ĐÃ SẴN SÀNG gõ lệnh đó (hoặc 's' để BỎ QUA kịch bản này): ").strip().lower()
        if ans == "s":
            print("   (bỏ qua %s)" % scenario)
            return None
        if label == 1:
            print("   >> CHẠY lệnh tấn công NGAY BÂY GIỜ. Bắt đầu ghi...")
        else:
            print("   >> CHẠY lệnh tạo lưu lượng. Bắt đầu ghi...")

        tmp = tempfile.NamedTemporaryFile(prefix="synflood_%s_" % scenario, suffix=".jsonl",
                                          delete=False, mode="w")
        tmp.close()
        try:
            summary = collect_session(run_full, scenario, duration, tmp.name,
                                      note=attacker_command(scenario, victim, port, duration),
                                      tick_cb=_countdown_tick)
        except KeyboardInterrupt:
            os.unlink(tmp.name)
            print("\n   (dừng sớm — coi như làm lại)")
            continue

        print("   >> DỪNG lệnh bên kia nếu còn chạy.")
        _print_scenario_summary(summary)
        warn = _sanity_warnings(summary, baseline)
        for w in warn:
            print("   CẢNH BÁO:", w)

        prompt = ">> Enter để GIỮ và sang kịch bản sau; 'r' để LÀM LẠI kịch bản này; 's' để bỏ: "
        choice = input(prompt).strip().lower()
        if choice == "r":
            os.unlink(tmp.name)
            print("   (làm lại %s)" % scenario)
            continue
        if choice == "s":
            os.unlink(tmp.name)
            print("   (bỏ %s, không giữ dữ liệu)" % scenario)
            return None
        _append_file(tmp.name, out_path)
        os.unlink(tmp.name)
        print("   (đã gộp %d mẫu vào %s)" % (summary["n_samples"], out_path))
        return summary


def _print_scenario_summary(s):
    print("   Kết quả: %d mẫu (~%d cửa sổ) | syn_recv_max=%d, syncookies=%d, passive=%d, drops=%d" % (
        s["n_samples"], s["n_windows"], s["syn_recv_max"], s["syncookies_total"],
        s["passive_total"], s["drops_total"]))


def _sanity_warnings(summary, baseline):
    warns = []
    if summary["n_windows"] < 10:
        warns.append("Kịch bản quá ít (%d cửa sổ) — nên tăng --duration." % summary["n_windows"])
    if summary["label"] == 1:
        # Dấu hiệu quên chạy lệnh tấn công: tín hiệu không vượt nền lành rõ rệt.
        atk_signal = summary["syn_recv_max"] + summary["syncookies_total"] + summary["drops_total"]
        base_signal = baseline["syn_recv_max"] + baseline["syncookies_total"] + baseline["drops_total"]
        if atk_signal <= max(5, 2 * base_signal):
            warns.append("Số liệu lúc 'tấn công' KHÔNG khác nền lành (tín hiệu=%d, nền=%d). "
                         "Có thể bạn QUÊN chạy lệnh tấn công — cân nhắc làm lại." % (atk_signal, base_signal))
    return warns


def main(argv=None):
    parser = argparse.ArgumentParser(description="Dẫn thu một lượt dữ liệu SYN flood (8 kịch bản).")
    parser.add_argument("--run", required=True, metavar="RUN",
                        help="Bắt buộc một trong: " + ", ".join(VALID_RUNS)
                             + " (run_1/2/3 huấn luyện, run_4_holdout để đánh giá).")
    parser.add_argument("--victim-ip", required=True, help="IP victim mà máy tấn công sẽ nhắm tới.")
    parser.add_argument("--port", type=int, default=80, help="Cổng dịch vụ (mặc định 80).")
    parser.add_argument("--duration", type=int, default=30, help="Giây thu mỗi kịch bản (mặc định 30).")
    parser.add_argument("--out", default=DEFAULT_DATASET, help="File dataset (append).")
    args = parser.parse_args(argv)

    if args.run not in VALID_RUNS:
        parser.error("tên lượt không hợp lệ: %r. Chỉ nhận: %s "
                     "(không còn chấp nhận viết tắt run_1/run_2/...)."
                     % (args.run, ", ".join(VALID_RUNS)))

    run_full = args.run
    out_dir = os.path.dirname(args.out)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    print("=" * 66)
    print(" DẪN THU DỮ LIỆU — lượt %s" % run_full)
    print(" victim=%s cổng=%d | mỗi kịch bản %ds | ghi vào %s" % (
        args.victim_ip, args.port, args.duration, args.out))
    print(" Script KHÔNG tự chạy lệnh tấn công — bạn tự gõ trên máy khác.")
    print("=" * 66)

    # Nền lành tích lũy dần từ 3 kịch bản lành đầu để phát hiện 'quên tấn công'.
    baseline = {"syn_recv_max": 0, "syncookies_total": 0, "drops_total": 0}
    collected = []
    for scenario in SCENARIO_ORDER:
        summary = run_one_scenario(run_full, scenario, args.victim_ip, args.port,
                                   args.duration, args.out, baseline)
        if summary is None:
            continue
        collected.append(summary)
        if summary["label"] == 0:
            baseline["syn_recv_max"] = max(baseline["syn_recv_max"], summary["syn_recv_max"])
            baseline["syncookies_total"] = max(baseline["syncookies_total"], summary["syncookies_total"])
            baseline["drops_total"] = max(baseline["drops_total"], summary["drops_total"])
        if scenario != SCENARIO_ORDER[-1]:
            print("   ... nghỉ %ds cho counter về nền ..." % REST_SECONDS)
            time.sleep(REST_SECONDS)

    _print_run_summary(collected, run_full, args.out)
    return 0


def _print_run_summary(collected, run_full, out_path):
    print("\n" + "=" * 66)
    print(" TỔNG KẾT LƯỢT %s" % run_full)
    print("=" * 66)
    print(" %-20s %-6s %8s %8s" % ("kịch bản", "nhãn", "mẫu", "cửa sổ"))
    by_label = {0: 0, 1: 0}
    for s in collected:
        print(" %-20s %-6d %8d %8d" % (s["scenario"], s["label"], s["n_samples"], s["n_windows"]))
        by_label[s["label"]] += s["n_windows"]
    print(" " + "-" * 44)
    print(" Cửa sổ theo nhãn:  lành(0)=%d   tấn công(1)=%d   tổng=%d" % (
        by_label[0], by_label[1], by_label[0] + by_label[1]))
    missing = [s for s in SCENARIO_ORDER if s not in {c["scenario"] for c in collected}]
    if missing:
        print(" THIẾU kịch bản (đã bỏ):", ", ".join(missing))
    if by_label[0] == 0 or by_label[1] == 0:
        print(" CẢNH BÁO: thiếu hẳn một nhãn — cần cả lành lẫn tấn công để huấn luyện.")
    print(" Dataset: %s" % out_path)
    print(" Nhắc: thu đủ 4 lượt (run_1_train, run_2_train, run_3_train, run_4_holdout) "
          "rồi chạy synflood_train.py.")


if __name__ == "__main__":
    sys.exit(main())
