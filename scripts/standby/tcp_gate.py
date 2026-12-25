#!/usr/bin/env python3
"""Cổng gác PostgreSQL trên địa chỉ Tailscale.

PostgreSQL chỉ được công bố ở 127.0.0.1. Tiến trình này (chạy ở mạng của máy, không phải mạng Docker) mở cổng 5432
trên ĐÚNG địa chỉ Tailscale của máy này và chỉ chuyển tiếp kết nối đến từ ĐÚNG địa chỉ Tailscale của máy bên kia.
Lý do phải có nó: kết nối đi qua cổng do Docker công bố hiện ra trong PostgreSQL với địa chỉ của cổng nối Docker,
nên pg_hba.conf không lọc được theo địa chỉ Tailscale.

Biến môi trường: GATE_BIND (địa chỉ Tailscale của máy này), GATE_ALLOW (địa chỉ được phép, cách nhau dấu phẩy),
GATE_PORT (mặc định 5432), GATE_TARGET (mặc định 127.0.0.1:5432). Chỉ dùng thư viện chuẩn.
"""
import asyncio
import ipaddress
import os
import sys
import time

REJECT_LOG_EVERY_SECONDS = 60.0


def parse_allow(raw):
    """Danh sách địa chỉ được phép; mục không phải địa chỉ IP đơn bị bỏ (không nhận dải mạng)."""
    allowed = set()
    for item in (raw or "").replace(";", ",").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            allowed.add(str(ipaddress.ip_address(item)))
        except ValueError:
            print(f"[gate] bỏ qua mục không hợp lệ trong GATE_ALLOW: {item!r}", flush=True)
    return frozenset(allowed)


def is_allowed(peer_ip, allowed):
    return bool(peer_ip) and peer_ip in allowed


async def _pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001 - đang đóng, không còn gì để làm
            pass


class Gate:
    def __init__(self, allowed, target_host, target_port):
        self.allowed, self.target_host, self.target_port = allowed, target_host, target_port
        self.accepted = self.rejected = 0
        self._last_reject_log = {}

    async def handle(self, reader, writer):
        peer = (writer.get_extra_info("peername") or ("", 0))[0]
        if not is_allowed(peer, self.allowed):
            self.rejected += 1
            now = time.monotonic()
            if now - self._last_reject_log.get(peer, -REJECT_LOG_EVERY_SECONDS) >= REJECT_LOG_EVERY_SECONDS:
                self._last_reject_log[peer] = now
                print(f"[gate] TỪ CHỐI kết nối từ {peer}: không phải máy bên kia", flush=True)
            writer.close()
            return
        self.accepted += 1
        try:
            up_reader, up_writer = await asyncio.open_connection(self.target_host, self.target_port)
        except OSError as exc:
            print(f"[gate] {peer} được phép nhưng PostgreSQL ở {self.target_host}:{self.target_port} không nhận kết nối ({exc.__class__.__name__})", flush=True)
            writer.close()
            return
        await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))


async def serve(bind, port, allowed, target_host, target_port):
    gate = Gate(allowed, target_host, target_port)
    server = await asyncio.start_server(gate.handle, bind, port)
    print(f"[gate] mở {bind}:{port} → {target_host}:{target_port}, chỉ nhận từ: {', '.join(sorted(allowed))}", flush=True)
    async with server:
        await server.serve_forever()


def main():
    bind = os.environ.get("GATE_BIND", "").strip()
    allowed = parse_allow(os.environ.get("GATE_ALLOW", ""))
    port = int(os.environ.get("GATE_PORT", "5432"))
    target_host, _, target_port = os.environ.get("GATE_TARGET", "127.0.0.1:5432").rpartition(":")
    if not bind or not allowed:
        print("[gate] chưa khai báo SELF_TAILSCALE_IP / PEER_TAILSCALE_IP — không mở cổng nào (chờ cấu hình).", flush=True)
        while True:
            time.sleep(3600)
    try:
        ipaddress.ip_address(bind)
    except ValueError:
        sys.exit(f"[gate] GATE_BIND không phải địa chỉ IP: {bind!r}")
    if bind in ("0.0.0.0", "::"):
        sys.exit("[gate] không được mở trên mọi địa chỉ (0.0.0.0) — chỉ địa chỉ Tailscale của máy này.")
    try:
        asyncio.run(serve(bind, port, allowed, target_host or "127.0.0.1", int(target_port)))
    except OSError as exc:
        # Thường là Tailscale chưa lên lúc máy vừa khởi động: thoát để Docker thử lại, PostgreSQL không bị ảnh hưởng.
        print(f"[gate] chưa mở được {bind}:{port} ({exc.strerror or exc}); sẽ thử lại.", flush=True)
        time.sleep(5)
        sys.exit(1)


if __name__ == "__main__":
    main()
