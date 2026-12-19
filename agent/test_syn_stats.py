"""Test cho module đếm số liệu SYN (agent/syn_stats.py).

Dùng file /proc giả trong thư mục tạm để không phụ thuộc máy chạy test.
"""
import os

import pytest

import syn_stats


SNMP_HEADER = ("Tcp: RtoAlgorithm RtoMin RtoMax MaxConn ActiveOpens PassiveOpens "
               "AttemptFails EstabResets CurrEstab InSegs OutSegs\n")
NETSTAT_HEADER_NAMES = ["TcpExt:", "SyncookiesSent", "SyncookiesRecv", "ListenOverflows",
                        "ListenDrops", "TCPReqQFullDrop"]


def _write(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def _snmp(passive_opens):
    values = f"Tcp: 1 200 120000 -1 9970 {passive_opens} 265 348 114 1275438 1628044\n"
    return SNMP_HEADER + values


def _netstat(syncookies, overflows, drops, reqq):
    names = " ".join(NETSTAT_HEADER_NAMES) + "\n"
    values = f"TcpExt: {syncookies} 0 {overflows} {drops} {reqq}\n"
    return names + values


def _tcp_table(syn_recv=0, established=0):
    """Dựng /proc/net/tcp giả với số dòng state 03 (SYN_RECV) và 01 (ESTABLISHED)."""
    lines = ["  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"]
    n = 0
    for _ in range(syn_recv):
        lines.append(f"{n:4d}: 0100007F:0050 00000000:0000 03 00000000:00000000 00:00000000 00000000\n")
        n += 1
    for _ in range(established):
        lines.append(f"{n:4d}: 0100007F:0050 0200007F:C001 01 00000000:00000000 00:00000000 00000000\n")
        n += 1
    return "".join(lines)


@pytest.fixture
def paths(tmp_path):
    snmp = os.path.join(tmp_path, "snmp")
    netstat = os.path.join(tmp_path, "netstat")
    tcp = os.path.join(tmp_path, "tcp")
    return snmp, netstat, tcp


def _collector(paths, *, ipv6_missing=True):
    snmp, netstat, tcp = paths
    tcp_paths = (tcp,) if ipv6_missing else (tcp, tcp + "6")
    return syn_stats.SynStatsCollector(snmp_path=snmp, netstat_path=netstat, tcp_paths=tcp_paths)


def test_first_sample_returns_none(paths):
    snmp, netstat, tcp = paths
    _write(snmp, _snmp(100))
    _write(netstat, _netstat(0, 0, 0, 0))
    _write(tcp, _tcp_table(syn_recv=2, established=5))
    col = _collector(paths)
    assert col.sample(now=1000.0) is None  # lần đầu chỉ ghi mốc


def test_syn_recv_and_established_counted(paths):
    snmp, netstat, tcp = paths
    _write(snmp, _snmp(100))
    _write(netstat, _netstat(0, 0, 0, 0))
    _write(tcp, _tcp_table(syn_recv=7, established=3))
    col = _collector(paths)
    col.sample(now=1000.0)
    out = col.sample(now=1001.0)
    assert out["syn_recv"] == 7
    assert out["established"] == 3
    assert out["interval_s"] == 1.0


def test_counter_deltas_computed(paths):
    snmp, netstat, tcp = paths
    _write(tcp, _tcp_table(syn_recv=1))
    _write(snmp, _snmp(1000))
    _write(netstat, _netstat(10, 2, 3, 4))
    col = _collector(paths)
    col.sample(now=1000.0)
    # cửa sổ tiếp theo: counter tăng mạnh (giống lúc bị flood)
    _write(snmp, _snmp(1500))
    _write(netstat, _netstat(410, 12, 3, 9))
    out = col.sample(now=1001.0)
    assert out["passive_opens_delta"] == 500
    assert out["syncookies_sent_delta"] == 400
    assert out["listen_overflows_delta"] == 10
    assert out["listen_drops_delta"] == 0
    assert out["req_q_full_drop_delta"] == 5


def test_negative_delta_clamped_to_zero(paths):
    snmp, netstat, tcp = paths
    _write(tcp, _tcp_table())
    _write(snmp, _snmp(5000))
    _write(netstat, _netstat(0, 0, 0, 0))
    col = _collector(paths)
    col.sample(now=1000.0)
    _write(snmp, _snmp(10))  # counter bị reset (máy khởi động lại / wrap)
    out = col.sample(now=1001.0)
    assert out["passive_opens_delta"] == 0


def test_missing_counter_is_skipped_not_crash(paths):
    snmp, netstat, tcp = paths
    _write(tcp, _tcp_table(syn_recv=1))
    _write(snmp, _snmp(100))
    # netstat KHÔNG có TCPReqQFullDrop (giống kernel cũ)
    names = "TcpExt: SyncookiesSent ListenOverflows ListenDrops\n"
    _write(netstat, names + "TcpExt: 5 0 0\n")
    col = _collector(paths)
    col.sample(now=1000.0)
    _write(netstat, names + "TcpExt: 25 1 2\n")
    out = col.sample(now=1001.0)
    assert "req_q_full_drop_delta" not in out      # counter thiếu → bỏ qua
    assert out["syncookies_sent_delta"] == 20
    assert out["listen_overflows_delta"] == 1


def test_missing_proc_files_do_not_crash(paths):
    snmp, netstat, tcp = paths
    # Không tạo file nào cả → collector vẫn chạy, chỉ thiếu số liệu.
    col = _collector(paths)
    assert col.sample(now=1000.0) is None
    out = col.sample(now=1001.0)
    assert out["syn_recv"] == 0
    assert out["established"] == 0
    assert "passive_opens_delta" not in out
