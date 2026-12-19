"""Đếm số liệu SYN cho phát hiện SYN flood (chỉ đọc /proc, thuần stdlib).

Nguyên tắc kiến trúc: Agent CHỈ đếm số liệu, Manager chạy mô hình. Module này
không import scikit-learn và không ra bất kỳ quyết định nào.

Nguồn số liệu (quyết định đã chốt):
  - /proc/net/tcp, /proc/net/tcp6: đếm socket ở trạng thái SYN_RECV (cột state "03")
    và ESTABLISHED ("01") làm ngữ cảnh.
  - /proc/net/snmp (dòng "Tcp:"): PassiveOpens.
  - /proc/net/netstat (dòng "TcpExt:"): SyncookiesSent, TCPReqQFullDrop,
    ListenOverflows, ListenDrops.

Counter nào máy không có thì BỎ QUA (không thêm vào payload), không làm Agent lỗi.
Mọi lỗi đọc /proc được nuốt tại chỗ để module chạy tách biệt với phần còn lại
của Agent (heartbeat, telemetry khác vẫn chạy nếu module này hỏng).
"""

import time

# Trạng thái socket TCP trong /proc/net/tcp (hệ 16, cột thứ 4 — index 3).
_TCP_STATE_SYN_RECV = "03"
_TCP_STATE_ESTABLISHED = "01"

# Counter tích lũy cần đọc và tên trường delta tương ứng gửi lên Manager.
_SNMP_TCP_DELTAS = {
    "PassiveOpens": "passive_opens_delta",
}
_NETSTAT_EXT_DELTAS = {
    "SyncookiesSent": "syncookies_sent_delta",
    "TCPReqQFullDrop": "req_q_full_drop_delta",
    "ListenOverflows": "listen_overflows_delta",
    "ListenDrops": "listen_drops_delta",
}


def _count_tcp_states(tcp_paths):
    """Đếm số socket SYN_RECV và ESTABLISHED trên tất cả cổng cục bộ."""
    syn_recv = 0
    established = 0
    for path in tcp_paths:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                handle.readline()  # bỏ dòng header
                for line in handle:
                    cols = line.split()
                    if len(cols) < 4:
                        continue
                    state = cols[3]
                    if state == _TCP_STATE_SYN_RECV:
                        syn_recv += 1
                    elif state == _TCP_STATE_ESTABLISHED:
                        established += 1
        except OSError:
            # File không tồn tại (ví dụ không có IPv6) → bỏ qua, không lỗi.
            continue
    return syn_recv, established


def _read_named_counters(path, prefix, wanted):
    """Đọc counter từ file kiểu /proc/net/snmp hoặc /proc/net/netstat.

    Mỗi nhóm counter gồm hai dòng cùng tiền tố: một dòng tên, một dòng giá trị.
    Chỉ trả về các counter trong `wanted` thật sự có mặt; thiếu thì bỏ qua.
    """
    found = {}
    marker = prefix + ":"
    header = None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.readlines()
    except OSError:
        return found
    for line in lines:
        if not line.startswith(marker):
            continue
        parts = line.split()[1:]  # bỏ tiền tố "Tcp:" / "TcpExt:"
        if header is None:
            header = parts
            continue
        for name in wanted:
            if name in header:
                idx = header.index(name)
                if idx < len(parts):
                    try:
                        found[name] = int(parts[idx])
                    except ValueError:
                        pass
        header = None  # ghép xong một cặp tên/giá trị
    return found


class SynStatsCollector:
    """Lấy mẫu số liệu SYN mỗi lần gọi `sample()`.

    Lần gọi đầu chỉ ghi mốc tích lũy và trả về None (chưa có delta). Từ lần thứ
    hai trở đi trả về dict đặc trưng cho khoảng vừa trôi qua. Giá trị delta âm
    (counter bị reset/wrap) được kẹp về 0.
    """

    def __init__(self, snmp_path="/proc/net/snmp", netstat_path="/proc/net/netstat",
                 tcp_paths=("/proc/net/tcp", "/proc/net/tcp6")):
        self._snmp_path = snmp_path
        self._netstat_path = netstat_path
        self._tcp_paths = tuple(tcp_paths)
        self._prev = None  # (timestamp, dict counter tích lũy)

    def _read_cumulative(self):
        cumulative = {}
        cumulative.update(_read_named_counters(self._snmp_path, "Tcp", _SNMP_TCP_DELTAS))
        cumulative.update(_read_named_counters(self._netstat_path, "TcpExt", _NETSTAT_EXT_DELTAS))
        return cumulative

    def sample(self, now=None):
        """Một lần lấy mẫu. Trả về dict payload hoặc None (lần đầu)."""
        if now is None:
            now = time.time()
        syn_recv, established = _count_tcp_states(self._tcp_paths)
        cumulative = self._read_cumulative()

        prev = self._prev
        self._prev = (now, cumulative)
        if prev is None:
            return None

        prev_ts, prev_counters = prev
        interval = now - prev_ts
        if interval <= 0:
            interval = 1.0

        payload = {
            "ts": round(now, 3),
            "interval_s": round(interval, 3),
            "syn_recv": syn_recv,
            "established": established,
        }

        # Delta chỉ tính khi counter có ở CẢ hai lần đọc, tránh delta rác lúc
        # counter mới xuất hiện giữa chừng.
        for source in (_SNMP_TCP_DELTAS, _NETSTAT_EXT_DELTAS):
            for raw_name, field in source.items():
                if raw_name in cumulative and raw_name in prev_counters:
                    delta = cumulative[raw_name] - prev_counters[raw_name]
                    if delta < 0:
                        delta = 0
                    payload[field] = delta
        return payload
