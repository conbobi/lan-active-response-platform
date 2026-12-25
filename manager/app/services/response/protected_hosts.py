"""Địa chỉ mà tên miền công khai của Manager phân giải ra — phía Manager cũng từ chối lệnh chặn các địa chỉ đó.

Chỉ hoạt động khi ``LARP_PROTECTED_HOSTS`` có giá trị (danh sách tên máy, cách nhau bằng dấu phẩy; mặc định rỗng →
mô-đun không làm gì và ``manager_protected()`` chạy đúng như trước). Agent vẫn có lớp kiểm tra riêng, chặt hơn, ngay
trước khi áp rule; lớp ở Manager chỉ để từ chối sớm và nói rõ lý do.

Phân giải tên chạy trong một luồng riêng và được giữ tạm ``TTL`` giây, nên không khóa vòng lặp của Manager quá
``FIRST_WAIT`` giây (chỉ ở lần hỏi đầu tiên). Mất Internet thì giữ kết quả gần nhất còn biết.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import threading
import time
from typing import Dict, List, Optional, Set

TTL = 300.0          # giây giữ tạm kết quả phân giải
FIRST_WAIT = 1.5     # giây tối đa chờ lần phân giải đầu tiên

_lock = threading.Lock()
_addresses: Dict[str, Set[str]] = {}     # host → các địa chỉ đã biết (giữ lại khi lần phân giải sau thất bại)
_resolved_at: Dict[str, float] = {}
_running: Dict[str, threading.Thread] = {}


def hosts() -> List[str]:
    out = []
    for item in (os.environ.get("LARP_PROTECTED_HOSTS") or "").split(","):
        item = item.strip().lower()
        if item and item not in out:
            out.append(item)
    return out


def _resolve(host: str) -> None:
    try:
        found = {str(info[4][0]).split("%")[0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
    except OSError:
        found = set()
    with _lock:
        if found:
            _addresses[host] = found
        _resolved_at[host] = time.monotonic()
        _running.pop(host, None)


def _refresh(host: str) -> Optional[threading.Thread]:
    with _lock:
        fresh = host in _resolved_at and time.monotonic() - _resolved_at[host] < TTL
        if fresh or host in _running:
            return _running.get(host)
        thread = threading.Thread(target=_resolve, args=(host,), name=f"protected-host-{host}", daemon=True)
        _running[host] = thread
    thread.start()
    return thread


def refusal(address) -> Optional[str]:
    """Lý do từ chối nếu ``address`` là một địa chỉ của tên miền công khai của Manager; None nếu không phải."""
    target = str(ipaddress.ip_address(str(address)))
    for host in hosts():
        thread = _refresh(host)
        if thread is not None and host not in _addresses:
            thread.join(FIRST_WAIT)          # lần đầu chưa có kết quả nào: chờ ngắn
        with _lock:
            known = set(_addresses.get(host, ()))
        if target in known:
            return f"IP là địa chỉ của {host} (đường công khai tới Manager)"
    return None


def reset_for_tests() -> None:
    with _lock:
        _addresses.clear()
        _resolved_at.clear()
        _running.clear()
