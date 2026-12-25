#!/usr/bin/env python3
"""Bài thử chặn rồi gỡ một loạt địa chỉ qua API web, đo thời gian từng lần. Chỉ gọi API có sẵn.

  LARP_USER=... LARP_PASS=... scripts/chia_tai/thu_chan_go.py --dau 21 --so 5 [--url http://127.0.0.1]
                                                              [--agent metasploitable3-ub1404] [--chi-chan | --chi-go]

Địa chỉ thử luôn nằm trong 203.0.113.0/24 (dải TEST-NET-3, không định tuyến trên Internet). Tên đăng nhập và mật
khẩu chỉ lấy từ biến môi trường, không ghi ra đâu. In một dòng cho mỗi địa chỉ và một dòng tổng kết; mã thoát 0 khi
mọi địa chỉ đều đạt.
"""
import argparse
import collections
import json
import os
import sys
import time
import urllib.error
import urllib.request

DONE_BLOCK = {"VERIFIED", "FAILED", "TIMEOUT", "VERIFICATION_FAILED", "REJECTED"}
UA = "larp-acceptance/1.0"   # Cloudflare chặn User-Agent mặc định của urllib


class Api:
    def __init__(self, base):
        self.base, self.token, self.served = base.rstrip("/"), None, collections.Counter()

    def call(self, method, path, body=None):
        headers = {"User-Agent": UA, "Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                self.served[response.headers.get("X-Manager") or "-"] += 1
                return response.status, json.load(response)
        except urllib.error.HTTPError as error:
            self.served[error.headers.get("X-Manager") or "-"] += 1
            try:
                return error.code, json.load(error)
            except ValueError:
                return error.code, {}
        except (urllib.error.URLError, OSError) as error:
            return 0, {"detail": type(error).__name__}

    def login(self):
        status, body = self.call("POST", "/api/v1/auth/login",
                                 {"username": os.environ["LARP_USER"], "password": os.environ["LARP_PASS"]})
        self.token = body.get("access_token")
        if not self.token:
            sys.exit(f"Đăng nhập không được (HTTP {status}).")

    def wait(self, block_id, done, limit):
        """Hỏi lại trạng thái tới khi `done(view)` đúng; trả (view, số giây)."""
        start, view = time.time(), {}
        while time.time() - start < limit:
            status, view = self.call("GET", f"/api/v1/access-control/blocks/{block_id}")
            if status == 200 and done(view):
                break
            time.sleep(0.3)
        return view, time.time() - start


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1")
    parser.add_argument("--agent", default="metasploitable3-ub1404")
    parser.add_argument("--dau", type=int, default=21, help="số cuối của địa chỉ đầu tiên trong 203.0.113.0/24")
    parser.add_argument("--so", type=int, default=5)
    parser.add_argument("--cho", type=float, default=60, help="số giây tối đa đợi mỗi lần")
    parser.add_argument("--chi-chan", action="store_true")
    parser.add_argument("--chi-go", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.dau <= 254 or not 1 <= args.so <= 255 - args.dau:
        sys.exit("Địa chỉ thử phải nằm trong 203.0.113.1–254.")
    api = Api(args.url)
    api.login()
    ips = [f"203.0.113.{n}" for n in range(args.dau, args.dau + args.so)]
    blocks, ok_block, ok_unblock = {}, 0, 0

    if not args.chi_go:
        for ip in ips:
            start = time.time()
            status, view = api.call("POST", "/api/v1/access-control/blocks", {
                "agent_id": args.agent, "target_ip": ip, "approve": True,
                "reason": "Nghiệm thu chia tải: địa chỉ thử TEST-NET-3"})
            if status not in (200, 201) or not view.get("id"):
                print(f"CHẶN {ip}: HỎNG — HTTP {status} {str(view.get('detail') or view.get('message') or '')[:120]}")
                continue
            if view.get("approve_error"):
                print(f"CHẶN {ip}: HỎNG — chưa duyệt được: {view['approve_error'][:120]}")
                blocks[ip] = view["id"]
                continue
            view, _ = api.wait(view["id"], lambda v: v.get("status") in DONE_BLOCK, args.cho)
            good = view.get("status") == "VERIFIED" and view.get("effective_state") == "BLOCKED"
            ok_block += good
            blocks[ip] = view.get("id")
            print(f"CHẶN {ip}: {'đạt' if good else 'HỎNG'} — {view.get('status')}/{view.get('effective_state')} "
                  f"sau {time.time() - start:.1f} giây")

    if not args.chi_chan:
        if args.chi_go:      # tìm lại các lệnh chặn đang hiệu lực của những địa chỉ này
            _, listing = api.call("GET", f"/api/v1/access-control/blocks?agent_id={args.agent}&state=active&limit=500")
            for item in listing.get("items", []):
                if item.get("target_ip") in ips:
                    blocks.setdefault(item["target_ip"], item["id"])
        for ip in ips:
            block_id = blocks.get(ip)
            if not block_id:
                print(f"GỠ   {ip}: bỏ qua — không có lệnh chặn nào để gỡ")
                continue
            start = time.time()
            status, view = api.call("POST", f"/api/v1/access-control/blocks/{block_id}/unblock",
                                    {"reason": "Nghiệm thu chia tải: gỡ địa chỉ thử"})
            unblock = (view or {}).get("unblock") or {}
            if status in (200, 201) and unblock.get("status") == "PENDING_APPROVAL":
                status, view = api.call("POST", f"/api/v1/access-control/unblocks/{unblock['id']}/approve")
            if status not in (200, 201):
                print(f"GỠ   {ip}: HỎNG — HTTP {status} {str((view or {}).get('detail') or '')[:120]}")
                continue
            view, _ = api.wait(block_id, lambda v: v.get("effective_state") in {"UNBLOCKED", "UNKNOWN"}
                               and ((v.get("unblock") or {}).get("status") not in {"DISPATCHED", "PENDING_APPROVAL"}),
                               args.cho)
            good = view.get("effective_state") == "UNBLOCKED"
            ok_unblock += good
            print(f"GỠ   {ip}: {'đạt' if good else 'HỎNG'} — {(view.get('unblock') or {}).get('status')}/"
                  f"{view.get('effective_state')} sau {time.time() - start:.1f} giây")

    parts = []
    if not args.chi_go:
        parts.append(f"chặn {ok_block}/{len(ips)}")
    if not args.chi_chan:
        parts.append(f"gỡ {ok_unblock}/{len(ips)}")
    print("TỔNG: " + ", ".join(parts) + " | Manager trả lời: " +
          ", ".join(f"{name}={count}" for name, count in sorted(api.served.items())))
    wanted = (0 if args.chi_go else len(ips)) + (0 if args.chi_chan else len(ips))
    sys.exit(0 if ok_block + ok_unblock == wanted else 1)


if __name__ == "__main__":
    main()
