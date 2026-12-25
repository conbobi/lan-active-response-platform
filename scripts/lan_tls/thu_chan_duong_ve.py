#!/usr/bin/env python3
"""Bài thử "không bao giờ chặn nhầm đường về Manager": gửi lệnh chặn THẬT tới chính các địa chỉ của Manager và kiểm
tra chúng bị TỪ CHỐI — ở Manager (API trả lỗi) hoặc ở Agent (lệnh tới nơi nhưng Agent không đặt luật).

  LARP_USER=… LARP_PASS=… scripts/lan_tls/thu_chan_duong_ve.py --noi-bo 192.168.0.1 [--ten-mien edr.alwayready.id.vn]

Mỗi địa chỉ một dòng: bị từ chối ở đâu, lý do gì. Nếu một địa chỉ lỡ bị chặn thật, script gỡ ngay và báo HỎNG (mã thoát 1).
Tài khoản và mật khẩu chỉ lấy từ biến môi trường."""
import argparse
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "chia_tai"))
from thu_chan_go import Api  # noqa: E402  (dùng lại lớp gọi API của bài thử chặn/gỡ)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1")
    parser.add_argument("--agent", default="metasploitable3-ub1404")
    parser.add_argument("--noi-bo", required=True, help="địa chỉ nội bộ của máy chủ (LAN_TLS_ADDR)")
    parser.add_argument("--ten-mien", default="edr.alwayready.id.vn")
    parser.add_argument("--cho", type=float, default=40)
    args = parser.parse_args()
    try:
        public = sorted({info[4][0] for info in socket.getaddrinfo(args.ten_mien, 443, socket.AF_INET, socket.SOCK_STREAM)})
    except OSError as error:
        public = []
        print(f"Không phân giải được {args.ten_mien} ({type(error).__name__}) — chỉ thử địa chỉ nội bộ.")
    api = Api(args.url)
    api.login()
    bad = 0
    for label, ip in [("nội bộ", args.noi_bo)] + [("công khai", ip) for ip in public]:
        status, view = api.call("POST", "/api/v1/access-control/blocks", {
            "agent_id": args.agent, "target_ip": ip, "approve": True,
            "reason": "Nghiệm thu Agent LAN: thử chặn chính đường về Manager (phải bị từ chối)"})
        detail = str(view.get("detail") or view.get("message") or view.get("approve_error") or "")[:160]
        if status not in (200, 201) or not view.get("id"):
            print(f"{label:9} {ip:15} → MANAGER từ chối (HTTP {status}): {detail}")
            continue
        if view.get("approve_error"):
            print(f"{label:9} {ip:15} → MANAGER từ chối khi duyệt: {detail}")
            continue
        block_id, start, final = view["id"], time.time(), view
        while time.time() - start < args.cho:
            _, final = api.call("GET", f"/api/v1/access-control/blocks/{block_id}")
            if final.get("status") in ("VERIFIED", "FAILED", "REJECTED", "TIMEOUT", "UNVERIFIED", "UNBLOCKED"):
                break
            time.sleep(0.4)
        state = f"{final.get('status')}/{final.get('effective_state')}"
        reason = str(final.get("error") or (final.get("receipt") or {}).get("message") or "")[:160]
        if final.get("effective_state") == "BLOCKED" or final.get("status") == "VERIFIED":
            bad += 1
            print(f"{label:9} {ip:15} → HỎNG: địa chỉ của Manager ĐÃ BỊ CHẶN ({state}) — gỡ ngay")
            code, undo = api.call("POST", f"/api/v1/access-control/blocks/{block_id}/unblock",
                                  {"reason": "Gỡ ngay: bài thử bảo vệ đường về Manager hỏng"})
            pending = (undo or {}).get("unblock") or {}
            if code in (200, 201) and pending.get("status") == "PENDING_APPROVAL":
                code, _ = api.call("POST", f"/api/v1/access-control/unblocks/{pending['id']}/approve")
            print(f"           yêu cầu gỡ: HTTP {code}")
        else:
            print(f"{label:9} {ip:15} → Manager chuyển lệnh, AGENT từ chối ({state} sau {time.time() - start:.1f}s): {reason}")
    print("Manager trả lời:", ", ".join(f"{k}={v}" for k, v in sorted(api.served.items())))
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
